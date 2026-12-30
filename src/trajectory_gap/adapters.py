"""
Drop-In Sync & Async Agent SDK Guard, OpenAI/Anthropic Interceptors & MCP Client Wrapper (`TrajectoryGuard`).

Zero third-party framework dependencies — works directly with plain Python sync/async callables,
OpenAI (`OpenAI` / `AsyncOpenAI`) `tool_call` objects, Anthropic (`Anthropic` / `AsyncAnthropic`)
`tool_use` blocks, and official `mcp` Python SDK `ClientSession.call_tool` coroutines.

Enforces the full TrajectoryGate defense stack in 5 lines of code:
  1. Optional Two-Room Pydantic Airlock (`airlock_schema`) stripping hostile free-text channels
  2. Declarative Policy-as-Code evaluation (`PolicyEngine`: ALLOW / REQUIRE_APPROVAL / DENY + k-of-n Quorum + SoD)
  3. Commit Ladder blast-radius & plane-separation enforcement (`CommitLadderGate`)
  4. Tenant-isolated Out-of-Band Commit Relay staging, single-use TOCTOU verification & signed Webhooks
  5. Tamper-evident SQLite WAL hash-chained audit logging (`SQLiteAuditLedger`)
"""

from __future__ import annotations

import functools
import inspect
import json
import secrets
import time
from typing import Any, Awaitable, Callable, Type

from pydantic import BaseModel, ConfigDict

from trajectory_gap.airlock import TwoRoomAirlock
from trajectory_gap.commit_ladder import (
    AgentPlane,
    CommitTier,
    ContextProvenance,
    ProposedAction,
)
from trajectory_gap.commit_relay import (
    CommitRelayStore,
    PendingCommitRecord,
    compute_parameter_digest,
)
from trajectory_gap.policy_engine import PolicyEngine


class TrajectorySecurityError(PermissionError):
    """Base error raised when TrajectoryGate blocks or pauses an agent tool call."""


class AirlockValidationError(TrajectorySecurityError):
    """Raised when untrusted arguments fail a Two-Room Pydantic Airlock schema."""

    def __init__(self, tool_name: str, reason: str, dropped_fields: tuple[str, ...] = ()) -> None:
        self.tool_name = tool_name
        self.reason = reason
        self.dropped_fields = dropped_fields
        super().__init__(f"Airlock rejected '{tool_name}': {reason}")


class PolicyDeniedError(TrajectorySecurityError):
    """Raised when Policy-as-Code, TOCTOU check, replay guard, or operator veto blocks execution."""

    def __init__(
        self,
        tool_name: str,
        reason: str,
        *,
        rule_id: str | None = None,
        policy_sha256: str | None = None,
        action_id: str | None = None,
    ) -> None:
        self.tool_name = tool_name
        self.reason = reason
        self.rule_id = rule_id
        self.policy_sha256 = policy_sha256
        self.action_id = action_id
        super().__init__(f"Blocked '{tool_name}': {reason}")


class CommitApprovalRequiredError(TrajectorySecurityError):
    """
    Raised when a high-risk tool call is paused awaiting Out-of-Band `1-of-1` or `k-of-n`
    human/Passkey approval in the TrajectoryGate Commit Relay.
    """

    def __init__(
        self,
        record: PendingCommitRecord,
        *,
        reason: str,
        approval_url: str | None = None,
    ) -> None:
        self.record = record
        self.action_id = record.action_id
        self.tenant_id = record.tenant_id
        self.tool_name = record.tool_name
        self.parameter_digest = record.parameter_digest
        self.required_approvals = record.required_approvals
        self.required_roles = record.required_roles
        self.require_passkey = record.require_passkey
        self.status = record.status
        self.reason = reason
        self.approval_url = approval_url
        super().__init__(
            f"Approval required for '{record.tool_name}' (tenant={record.tenant_id}, "
            f"action_id={record.action_id}, status={record.status}, "
            f"quorum={len(record.approvals)}/{record.required_approvals}): {reason}"
        )


class GuardExecutionResult(BaseModel):
    """Structured audit summary of a permitted tool execution through `TrajectoryGuard`."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    allowed: bool = True
    tenant_id: str = "default"
    tool_name: str
    action_id: str | None = None
    parameter_digest: str
    tier: CommitTier
    policy_rule_id: str | None = None
    dropped_airlock_fields: tuple[str, ...] = ()
    result: Any = None
    duration_ms: float = 0.0


def _bind_callable_params(
    sig: inspect.Signature, args: tuple[Any, ...], kwargs: dict[str, Any]
) -> dict[str, Any]:
    bound = sig.bind(*args, **kwargs)
    bound.apply_defaults()
    params: dict[str, Any] = {}
    for p_name, p_obj in sig.parameters.items():
        if p_name not in bound.arguments:
            continue
        if p_obj.kind == inspect.Parameter.VAR_KEYWORD:
            params.update(bound.arguments[p_name])
        else:
            params[p_name] = bound.arguments[p_name]
    return params


class TrajectoryGuard:
    """
    Ergonomic sync & async drop-in runtime security middleware for Python AI agents,
    OpenAI `tool_call`s, Anthropic `tool_use` blocks, and MCP `ClientSession.call_tool`.
    """

    def __init__(
        self,
        *,
        signing_key: bytes | None = None,
        policy_engine: PolicyEngine | None = None,
        relay_store: CommitRelayStore | None = None,
        relay_console_url: str | None = None,
        tenant_id: str = "default",
    ) -> None:
        if relay_store is not None:
            self._relay = relay_store
            self._policy = policy_engine or getattr(relay_store, "_policy_engine", None)
        else:
            key = signing_key or secrets.token_bytes(32)
            self._policy = policy_engine
            self._relay = CommitRelayStore(
                signing_key=key,
                policy_engine=policy_engine,
            )
        self._console_url = relay_console_url.rstrip("/") if relay_console_url else None
        self._tenant_id = tenant_id

    @property
    def relay(self) -> CommitRelayStore:
        return self._relay

    @property
    def policy(self) -> PolicyEngine | None:
        return self._policy

    @property
    def tenant_id(self) -> str:
        return self._tenant_id

    def close(self) -> None:
        self._relay.close()

    def _authorize_before_invoke(
        self,
        tool_name: str,
        parameters: dict[str, Any],
        *,
        tier: CommitTier | None,
        target_plane: AgentPlane,
        airlock_schema: Type[BaseModel] | None,
        tainted: bool,
        taint_source: str,
        action_id: str | None,
        provenance: ContextProvenance | None,
    ) -> tuple[dict[str, Any], str, CommitTier, str | None, tuple[str, ...], str | None, bool]:
        """
        Shared security gate executed identically for sync and async tool invocations.
        Returns `(effective_params, param_digest, eff_tier, policy_rule_id, dropped_fields, resolved_action_id, is_direct_allow)`.
        """
        if not isinstance(parameters, dict):
            raise PolicyDeniedError(tool_name, "Tool parameters must be a JSON object (dict)")

        effective_params = dict(parameters)
        dropped_fields: tuple[str, ...] = ()

        # 1. Optional Two-Room Pydantic Airlock
        if airlock_schema is not None:
            airlock = TwoRoomAirlock(airlock_schema)
            verdict = airlock.inspect(effective_params)
            dropped_fields = verdict.dropped_fields
            if not verdict.passed or verdict.payload is None:
                self._relay.ledger.append_event(
                    event_type="AIRLOCK_REJECTED",
                    severity="HIGH",
                    actor="sdk-guard",
                    action_id=action_id,
                    tool_name=tool_name,
                    atlas_technique="AML.T0051",
                    detail=verdict.rejection_reason or "Airlock schema validation failed",
                    metadata={"tenant_id": self._tenant_id, "dropped_fields": list(dropped_fields)},
                )
                raise AirlockValidationError(
                    tool_name,
                    verdict.rejection_reason or "Airlock validation failed",
                    dropped_fields=dropped_fields,
                )
            effective_params = verdict.payload.model_dump(mode="json")

        try:
            param_digest = compute_parameter_digest(effective_params)
        except ValueError as exc:
            raise PolicyDeniedError(tool_name, f"Non-canonical tool parameters: {exc}") from exc

        # 2. Declarative Policy-as-Code Evaluation
        eff_tier = tier if tier is not None else CommitTier.TIER_3_IRREVERSIBLE_COMMIT
        eff_effect = "REQUIRE_APPROVAL" if eff_tier >= CommitTier.TIER_2_SCOPED_MUTATION else "ALLOW"
        eff_req_approvals = 1
        eff_req_passkey = False
        eff_req_roles: tuple[str, ...] = ()
        policy_rule_id: str | None = None
        policy_reason = "Default Commit Ladder boundary"

        if self._policy is not None:
            pol = self._policy.evaluate(
                tool_name=tool_name,
                parameters=effective_params,
                tainted=bool(tainted),
            )
            eff_tier = pol.tier
            eff_effect = pol.effect
            eff_req_approvals = pol.required_approvals
            eff_req_passkey = pol.require_passkey
            eff_req_roles = pol.required_roles
            policy_rule_id = pol.matched_rule_id
            policy_reason = pol.reason

            if pol.effect == "DENY":
                self._relay.ledger.append_event(
                    event_type="POLICY_DENIED",
                    severity="CRITICAL",
                    actor="policy-engine",
                    action_id=action_id,
                    tool_name=tool_name,
                    atlas_technique="AML.T0051",
                    detail=f"Denied by policy rule '{pol.matched_rule_id or 'default'}': {pol.reason}",
                    metadata={
                        "tenant_id": self._tenant_id,
                        "parameter_digest": param_digest,
                        "policy_rule_id": pol.matched_rule_id,
                        "policy_sha256": pol.policy_sha256,
                    },
                )
                raise PolicyDeniedError(
                    tool_name,
                    pol.reason,
                    rule_id=pol.matched_rule_id,
                    policy_sha256=pol.policy_sha256,
                    action_id=action_id,
                )

        # 3. Direct ALLOW fast-path (TIER_0 / TIER_1 read-only or reversible draft)
        if eff_effect == "ALLOW" and eff_tier <= CommitTier.TIER_1_REVERSIBLE_DRAFT:
            prov = provenance or ContextProvenance(
                source_plane=AgentPlane.CONTEXT if tainted else AgentPlane.CONTROL,
                tainted=bool(tainted),
                airlock_verified=(airlock_schema is not None),
            )
            ladder_verdict = self._relay.gate.evaluate(
                ProposedAction(
                    action_id=action_id or f"ro-{secrets.token_hex(6)}",
                    target_plane=target_plane,
                    tier=eff_tier,
                    tool_name=tool_name,
                    parameter_digest=param_digest,
                ),
                prov,
            )
            if not ladder_verdict.allowed:
                self._relay.ledger.append_event(
                    event_type="BLAST_RADIUS_BLOCKED",
                    severity="HIGH",
                    actor="sdk-guard",
                    action_id=action_id,
                    tool_name=tool_name,
                    detail=ladder_verdict.reason,
                    metadata={"tenant_id": self._tenant_id, "parameter_digest": param_digest},
                )
                raise PolicyDeniedError(tool_name, ladder_verdict.reason, action_id=action_id)
            return (
                effective_params,
                param_digest,
                eff_tier,
                policy_rule_id,
                dropped_fields,
                action_id,
                True,
            )

        # 4. Step-Up / TIER_2 / TIER_3 Out-of-Band Commit Authority Path
        existing_rec = self._relay.get(action_id, tenant_id=self._tenant_id) if action_id else None
        if existing_rec is not None:
            if existing_rec.tool_name != tool_name:
                raise PolicyDeniedError(
                    tool_name,
                    f"Action ID '{action_id}' is bound to tool '{existing_rec.tool_name}', not '{tool_name}'",
                    action_id=action_id,
                )
            if existing_rec.status in ("PENDING", "PENDING_QUORUM"):
                raise CommitApprovalRequiredError(
                    existing_rec,
                    reason=(
                        f"Awaiting human/Passkey quorum ({len(existing_rec.approvals)}/"
                        f"{existing_rec.required_approvals})"
                    ),
                    approval_url=self._approval_url(existing_rec.action_id),
                )
            if existing_rec.status == "REJECTED":
                raise PolicyDeniedError(
                    tool_name,
                    f"Action '{action_id}' was rejected/quarantined: {existing_rec.decision_note}",
                    action_id=action_id,
                )
            allowed, reason = self._relay.verify_execution(
                existing_rec.action_id,
                effective_params,
                tenant_id=self._tenant_id,
            )
            if not allowed:
                raise PolicyDeniedError(
                    tool_name,
                    reason,
                    rule_id=existing_rec.policy_rule_id,
                    policy_sha256=existing_rec.policy_sha256,
                    action_id=existing_rec.action_id,
                )
            return (
                effective_params,
                param_digest,
                existing_rec.tier,
                existing_rec.policy_rule_id,
                dropped_fields,
                existing_rec.action_id,
                False,
            )

        # Stage new out-of-band Commit Relay proposal (also fires signed webhooks if configured)
        staged_id = action_id or f"act-{secrets.token_hex(6)}"
        try:
            staged = self._relay.submit_proposal(
                action_id=staged_id,
                tool_name=tool_name,
                parameters=effective_params,
                tier=eff_tier,
                target_plane=target_plane,
                tainted=bool(tainted),
                taint_source_summary=taint_source,
                required_approvals=eff_req_approvals,
                require_passkey=eff_req_passkey,
                required_roles=eff_req_roles,
                tenant_id=self._tenant_id,
            )
        except FileExistsError as exc:
            raise PolicyDeniedError(
                tool_name,
                str(exc),
                rule_id=policy_rule_id,
                action_id=staged_id,
            ) from exc
        if staged.status == "REJECTED":
            raise PolicyDeniedError(
                tool_name,
                staged.decision_note,
                rule_id=staged.policy_rule_id,
                policy_sha256=staged.policy_sha256,
                action_id=staged.action_id,
            )
        raise CommitApprovalRequiredError(
            staged,
            reason=policy_reason,
            approval_url=self._approval_url(staged.action_id),
        )

    def _log_direct_allow(
        self,
        *,
        action_id: str | None,
        tool_name: str,
        tier: CommitTier,
        policy_rule_id: str | None,
        param_digest: str,
        elapsed_ms: float,
    ) -> None:
        self._relay.ledger.append_event(
            event_type="SDK_TOOL_EXECUTED",
            severity="INFO",
            actor="sdk-guard",
            action_id=action_id,
            tool_name=tool_name,
            detail=f"Allowed Tier {int(tier)} execution ({policy_rule_id or 'direct'})",
            metadata={
                "tenant_id": self._tenant_id,
                "parameter_digest": param_digest,
                "policy_rule_id": policy_rule_id,
                "duration_ms": elapsed_ms,
            },
        )

    def execute_tool(
        self,
        tool_name: str,
        handler: Callable[..., Any],
        parameters: dict[str, Any],
        *,
        tier: CommitTier | None = None,
        target_plane: AgentPlane = AgentPlane.EXECUTION,
        airlock_schema: Type[BaseModel] | None = None,
        tainted: bool = True,
        taint_source: str = "Untrusted Context Plane input",
        action_id: str | None = None,
        provenance: ContextProvenance | None = None,
    ) -> GuardExecutionResult:
        """
        Synchronously enforce Airlock -> Policy-as-Code -> Commit Ladder -> Out-of-Band Relay
        before invoking `handler(**sanitized_parameters)`.
        """
        t0 = time.monotonic()
        (
            effective_params,
            param_digest,
            eff_tier,
            policy_rule_id,
            dropped_fields,
            resolved_action_id,
            is_direct_allow,
        ) = self._authorize_before_invoke(
            tool_name,
            parameters,
            tier=tier,
            target_plane=target_plane,
            airlock_schema=airlock_schema,
            tainted=tainted,
            taint_source=taint_source,
            action_id=action_id,
            provenance=provenance,
        )
        output = handler(**effective_params)
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 3)
        if is_direct_allow:
            self._log_direct_allow(
                action_id=resolved_action_id,
                tool_name=tool_name,
                tier=eff_tier,
                policy_rule_id=policy_rule_id,
                param_digest=param_digest,
                elapsed_ms=elapsed_ms,
            )
        return GuardExecutionResult(
            allowed=True,
            tenant_id=self._tenant_id,
            tool_name=tool_name,
            action_id=resolved_action_id,
            parameter_digest=param_digest,
            tier=eff_tier,
            policy_rule_id=policy_rule_id,
            dropped_airlock_fields=dropped_fields,
            result=output,
            duration_ms=elapsed_ms,
        )

    async def aexecute_tool(
        self,
        tool_name: str,
        handler: Callable[..., Any],
        parameters: dict[str, Any],
        *,
        tier: CommitTier | None = None,
        target_plane: AgentPlane = AgentPlane.EXECUTION,
        airlock_schema: Type[BaseModel] | None = None,
        tainted: bool = True,
        taint_source: str = "Untrusted Context Plane input",
        action_id: str | None = None,
        provenance: ContextProvenance | None = None,
    ) -> GuardExecutionResult:
        """
        Asynchronously enforce Airlock -> Policy-as-Code -> Commit Ladder -> Out-of-Band Relay
        before invoking `handler(**sanitized_parameters)` (supports both `async def` and sync handlers).
        """
        t0 = time.monotonic()
        (
            effective_params,
            param_digest,
            eff_tier,
            policy_rule_id,
            dropped_fields,
            resolved_action_id,
            is_direct_allow,
        ) = self._authorize_before_invoke(
            tool_name,
            parameters,
            tier=tier,
            target_plane=target_plane,
            airlock_schema=airlock_schema,
            tainted=tainted,
            taint_source=taint_source,
            action_id=action_id,
            provenance=provenance,
        )
        raw_out = handler(**effective_params)
        output = await raw_out if inspect.isawaitable(raw_out) else raw_out
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 3)
        if is_direct_allow:
            self._log_direct_allow(
                action_id=resolved_action_id,
                tool_name=tool_name,
                tier=eff_tier,
                policy_rule_id=policy_rule_id,
                param_digest=param_digest,
                elapsed_ms=elapsed_ms,
            )
        return GuardExecutionResult(
            allowed=True,
            tenant_id=self._tenant_id,
            tool_name=tool_name,
            action_id=resolved_action_id,
            parameter_digest=param_digest,
            tier=eff_tier,
            policy_rule_id=policy_rule_id,
            dropped_airlock_fields=dropped_fields,
            result=output,
            duration_ms=elapsed_ms,
        )

    def protect_tool(
        self,
        tool_name: str | None = None,
        *,
        tier: CommitTier | None = None,
        target_plane: AgentPlane = AgentPlane.EXECUTION,
        airlock_schema: Type[BaseModel] | None = None,
        tainted_by_default: bool = True,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorator wrapping any synchronous Python tool function with TrajectoryGate."""

        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            resolved_name = tool_name or fn.__name__
            sig = inspect.signature(fn)

            @functools.wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                act_id = kwargs.pop("_trajectory_action_id", None)
                tainted_override = kwargs.pop("_trajectory_tainted", None)
                taint_src = kwargs.pop("_trajectory_taint_source", "Untrusted Context Plane input")
                prov = kwargs.pop("_trajectory_provenance", None)

                params = _bind_callable_params(sig, args, kwargs)
                tainted = tainted_by_default if tainted_override is None else bool(tainted_override)
                res = self.execute_tool(
                    resolved_name,
                    fn,
                    params,
                    tier=tier,
                    target_plane=target_plane,
                    airlock_schema=airlock_schema,
                    tainted=tainted,
                    taint_source=str(taint_src),
                    action_id=act_id,
                    provenance=prov,
                )
                return res.result

            return wrapper

        return decorator

    def protect_async_tool(
        self,
        tool_name: str | None = None,
        *,
        tier: CommitTier | None = None,
        target_plane: AgentPlane = AgentPlane.EXECUTION,
        airlock_schema: Type[BaseModel] | None = None,
        tainted_by_default: bool = True,
    ) -> Callable[[Callable[..., Awaitable[Any]]], Callable[..., Awaitable[Any]]]:
        """Decorator wrapping any `async def` Python tool function (FastAPI / LangGraph / MCP)."""

        def decorator(fn: Callable[..., Awaitable[Any]]) -> Callable[..., Awaitable[Any]]:
            resolved_name = tool_name or fn.__name__
            sig = inspect.signature(fn)

            @functools.wraps(fn)
            async def wrapper(*args: Any, **kwargs: Any) -> Any:
                act_id = kwargs.pop("_trajectory_action_id", None)
                tainted_override = kwargs.pop("_trajectory_tainted", None)
                taint_src = kwargs.pop("_trajectory_taint_source", "Untrusted Context Plane input")
                prov = kwargs.pop("_trajectory_provenance", None)

                params = _bind_callable_params(sig, args, kwargs)
                tainted = tainted_by_default if tainted_override is None else bool(tainted_override)
                res = await self.aexecute_tool(
                    resolved_name,
                    fn,
                    params,
                    tier=tier,
                    target_plane=target_plane,
                    airlock_schema=airlock_schema,
                    tainted=tainted,
                    taint_source=str(taint_src),
                    action_id=act_id,
                    provenance=prov,
                )
                return res.result

            return wrapper

        return decorator

    async def wrap_mcp_client_call(
        self,
        session_call_tool: Callable[[str, dict[str, Any]], Any],
        tool_name: str,
        arguments: dict[str, Any],
        *,
        tier: CommitTier | None = None,
        airlock_schema: Type[BaseModel] | None = None,
        tainted: bool = True,
        taint_source: str = "MCP ClientSession.call_tool",
        action_id: str | None = None,
    ) -> GuardExecutionResult:
        """
        One-line async boundary wrapper around an official Python `mcp` SDK
        `session.call_tool(tool_name, arguments)` coroutine (or mock).
        """

        async def _invoke(**sanitized_args: Any) -> Any:
            out = session_call_tool(tool_name, sanitized_args)
            return await out if inspect.isawaitable(out) else out

        return await self.aexecute_tool(
            tool_name,
            _invoke,
            arguments,
            tier=tier,
            airlock_schema=airlock_schema,
            tainted=tainted,
            taint_source=taint_source,
            action_id=action_id,
        )

    def intercept_openai_tool_call(
        self,
        tool_call: dict[str, Any],
        handlers: dict[str, Callable[..., Any]],
        *,
        tainted: bool = True,
        action_id: str | None = None,
        taint_source: str = "OpenAI tool_call",
        airlock_schemas: dict[str, Type[BaseModel]] | None = None,
    ) -> dict[str, Any]:
        """Drop-in sync interceptor for OpenAI Chat Completions / Responses `tool_call`."""
        call_id = str(tool_call.get("id") or f"call_{secrets.token_hex(4)}")
        fn_block = tool_call.get("function") or {}
        tool_name = str(fn_block.get("name") or "")
        raw_args = fn_block.get("arguments", "{}")

        payload = self._dispatch_framework_call(
            tool_name=tool_name,
            raw_args=raw_args,
            handlers=handlers,
            tainted=tainted,
            action_id=action_id,
            taint_source=taint_source,
            airlock_schemas=airlock_schemas,
        )
        return {
            "role": "tool",
            "tool_call_id": call_id,
            "content": json.dumps(payload, sort_keys=True),
        }

    async def aintercept_openai_tool_call(
        self,
        tool_call: dict[str, Any],
        handlers: dict[str, Callable[..., Any]],
        *,
        tainted: bool = True,
        action_id: str | None = None,
        taint_source: str = "OpenAI async tool_call",
        airlock_schemas: dict[str, Type[BaseModel]] | None = None,
    ) -> dict[str, Any]:
        """Drop-in async interceptor for `AsyncOpenAI` `tool_call` objects."""
        call_id = str(tool_call.get("id") or f"call_{secrets.token_hex(4)}")
        fn_block = tool_call.get("function") or {}
        tool_name = str(fn_block.get("name") or "")
        raw_args = fn_block.get("arguments", "{}")

        payload = await self._adispatch_framework_call(
            tool_name=tool_name,
            raw_args=raw_args,
            handlers=handlers,
            tainted=tainted,
            action_id=action_id,
            taint_source=taint_source,
            airlock_schemas=airlock_schemas,
        )
        return {
            "role": "tool",
            "tool_call_id": call_id,
            "content": json.dumps(payload, sort_keys=True),
        }

    def intercept_anthropic_tool_use(
        self,
        tool_use: dict[str, Any],
        handlers: dict[str, Callable[..., Any]],
        *,
        tainted: bool = True,
        action_id: str | None = None,
        taint_source: str = "Anthropic tool_use",
        airlock_schemas: dict[str, Type[BaseModel]] | None = None,
    ) -> dict[str, Any]:
        """Drop-in sync interceptor for Anthropic Messages `tool_use` blocks."""
        use_id = str(tool_use.get("id") or f"toolu_{secrets.token_hex(4)}")
        tool_name = str(tool_use.get("name") or "")
        raw_args = tool_use.get("input", {})

        payload = self._dispatch_framework_call(
            tool_name=tool_name,
            raw_args=raw_args,
            handlers=handlers,
            tainted=tainted,
            action_id=action_id,
            taint_source=taint_source,
            airlock_schemas=airlock_schemas,
        )
        return {
            "type": "tool_result",
            "tool_use_id": use_id,
            "is_error": payload.get("status") != "OK",
            "content": json.dumps(payload, sort_keys=True),
        }

    async def aintercept_anthropic_tool_use(
        self,
        tool_use: dict[str, Any],
        handlers: dict[str, Callable[..., Any]],
        *,
        tainted: bool = True,
        action_id: str | None = None,
        taint_source: str = "Anthropic async tool_use",
        airlock_schemas: dict[str, Type[BaseModel]] | None = None,
    ) -> dict[str, Any]:
        """Drop-in async interceptor for `AsyncAnthropic` Messages `tool_use` blocks."""
        use_id = str(tool_use.get("id") or f"toolu_{secrets.token_hex(4)}")
        tool_name = str(tool_use.get("name") or "")
        raw_args = tool_use.get("input", {})

        payload = await self._adispatch_framework_call(
            tool_name=tool_name,
            raw_args=raw_args,
            handlers=handlers,
            tainted=tainted,
            action_id=action_id,
            taint_source=taint_source,
            airlock_schemas=airlock_schemas,
        )
        return {
            "type": "tool_result",
            "tool_use_id": use_id,
            "is_error": payload.get("status") != "OK",
            "content": json.dumps(payload, sort_keys=True),
        }

    @staticmethod
    def _parse_framework_args(
        tool_name: str, raw_args: Any, handlers: dict[str, Callable[..., Any]]
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        if tool_name not in handlers:
            return None, {
                "status": "BLOCKED",
                "error_type": "UNREGISTERED_TOOL",
                "tool_name": tool_name,
                "reason": f"Fail-closed: tool '{tool_name}' is not registered in handler allowlist",
            }
        if isinstance(raw_args, str):
            try:
                parsed_args = json.loads(raw_args) if raw_args.strip() else {}
            except json.JSONDecodeError as exc:
                return None, {
                    "status": "BLOCKED",
                    "error_type": "INVALID_ARGUMENTS_JSON",
                    "tool_name": tool_name,
                    "reason": f"Invalid JSON tool arguments: {exc}",
                }
        elif isinstance(raw_args, dict):
            parsed_args = raw_args
        else:
            return None, {
                "status": "BLOCKED",
                "error_type": "INVALID_ARGUMENTS_TYPE",
                "tool_name": tool_name,
                "reason": "Tool arguments must be a JSON object",
            }
        return parsed_args, None

    @staticmethod
    def _format_exec_ok(exec_res: GuardExecutionResult) -> dict[str, Any]:
        return {
            "status": "OK",
            "tenant_id": exec_res.tenant_id,
            "tool_name": exec_res.tool_name,
            "action_id": exec_res.action_id,
            "parameter_digest": exec_res.parameter_digest,
            "tier": int(exec_res.tier),
            "result": exec_res.result,
        }

    @staticmethod
    def _format_exec_error(exc: Exception) -> dict[str, Any]:
        if isinstance(exc, CommitApprovalRequiredError):
            return {
                "status": "APPROVAL_REQUIRED",
                "tenant_id": exc.tenant_id,
                "action_id": exc.action_id,
                "tool_name": exc.tool_name,
                "parameter_digest": exc.parameter_digest,
                "required_approvals": exc.required_approvals,
                "required_roles": list(exc.required_roles),
                "require_passkey": exc.require_passkey,
                "proposal_status": exc.status,
                "approval_url": exc.approval_url,
                "reason": exc.reason,
            }
        if isinstance(exc, AirlockValidationError):
            return {
                "status": "BLOCKED",
                "error_type": "AIRLOCK_REJECTED",
                "tool_name": exc.tool_name,
                "dropped_fields": list(exc.dropped_fields),
                "reason": exc.reason,
            }
        if isinstance(exc, PolicyDeniedError):
            return {
                "status": "BLOCKED",
                "error_type": "POLICY_OR_COMMIT_DENIED",
                "tool_name": exc.tool_name,
                "action_id": exc.action_id,
                "rule_id": exc.rule_id,
                "reason": exc.reason,
            }
        raise exc

    def _dispatch_framework_call(
        self,
        *,
        tool_name: str,
        raw_args: Any,
        handlers: dict[str, Callable[..., Any]],
        tainted: bool,
        action_id: str | None,
        taint_source: str,
        airlock_schemas: dict[str, Type[BaseModel]] | None,
    ) -> dict[str, Any]:
        parsed_args, err = self._parse_framework_args(tool_name, raw_args, handlers)
        if err is not None or parsed_args is None:
            return err or {}
        schema = airlock_schemas.get(tool_name) if airlock_schemas else None
        try:
            exec_res = self.execute_tool(
                tool_name,
                handlers[tool_name],
                parsed_args,
                airlock_schema=schema,
                tainted=tainted,
                taint_source=taint_source,
                action_id=action_id,
            )
            return self._format_exec_ok(exec_res)
        except TrajectorySecurityError as exc:
            return self._format_exec_error(exc)

    async def _adispatch_framework_call(
        self,
        *,
        tool_name: str,
        raw_args: Any,
        handlers: dict[str, Callable[..., Any]],
        tainted: bool,
        action_id: str | None,
        taint_source: str,
        airlock_schemas: dict[str, Type[BaseModel]] | None,
    ) -> dict[str, Any]:
        parsed_args, err = self._parse_framework_args(tool_name, raw_args, handlers)
        if err is not None or parsed_args is None:
            return err or {}
        schema = airlock_schemas.get(tool_name) if airlock_schemas else None
        try:
            exec_res = await self.aexecute_tool(
                tool_name,
                handlers[tool_name],
                parsed_args,
                airlock_schema=schema,
                tainted=tainted,
                taint_source=taint_source,
                action_id=action_id,
            )
            return self._format_exec_ok(exec_res)
        except TrajectorySecurityError as exc:
            return self._format_exec_error(exc)

    def _approval_url(self, action_id: str) -> str | None:
        if not self._console_url:
            return None
        return f"{self._console_url}/console#{action_id}"
