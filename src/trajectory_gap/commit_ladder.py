"""
Four-Plane Agent Separation & Four-Tier Commit Ladder.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
from enum import Enum, IntEnum

from pydantic import BaseModel, ConfigDict, Field


class AgentPlane(str, Enum):
    CONTROL = "CONTROL_PLANE"
    CONTEXT = "CONTEXT_PLANE"
    EXECUTION = "EXECUTION_PLANE"
    MEMORY = "MEMORY_PLANE"


class CommitTier(IntEnum):
    TIER_0_READ_ONLY = 0
    TIER_1_REVERSIBLE_DRAFT = 1
    TIER_2_SCOPED_MUTATION = 2
    TIER_3_IRREVERSIBLE_COMMIT = 3


class ContextProvenance(BaseModel):
    model_config = ConfigDict(frozen=True)

    source_plane: AgentPlane
    tainted: bool = True
    airlock_verified: bool = False
    recursion_depth: int = Field(default=0, ge=0)
    cumulative_tokens: int = Field(default=0, ge=0)


class ProposedAction(BaseModel):
    model_config = ConfigDict(frozen=True)

    action_id: str = Field(..., min_length=4, max_length=64)
    target_plane: AgentPlane
    tier: CommitTier
    tool_name: str = Field(..., min_length=1, max_length=64)
    parameter_digest: str = Field(..., min_length=8, max_length=128)
    approval_token: str | None = None


class BlastRadiusBudget(BaseModel):
    model_config = ConfigDict(frozen=True)

    max_recursion_depth: int = Field(default=6, ge=1, le=50)
    max_cumulative_tokens: int = Field(default=64_000, ge=500)
    max_mutations_per_session: int = Field(default=5, ge=0, le=1_000)


class CommitDecision(BaseModel):
    model_config = ConfigDict(frozen=True)

    allowed: bool
    required_step_up: bool = False
    reason: str


class CommitLadderGate:
    def __init__(self, *, signing_key: bytes, budget: BlastRadiusBudget | None = None) -> None:
        if len(signing_key) < 16:
            raise ValueError("signing_key must be at least 16 bytes")
        self._signing_key = signing_key
        self._budget = budget or BlastRadiusBudget()
        self._lock = threading.Lock()
        self._mutations_executed = 0
        self._consumed_tokens: set[str] = set()

    @property
    def mutations_executed(self) -> int:
        with self._lock:
            return self._mutations_executed

    def mint_hitl_token(
        self,
        action_id: str,
        tool_name: str,
        parameter_digest: str,
        *,
        tier: CommitTier = CommitTier.TIER_3_IRREVERSIBLE_COMMIT,
        target_plane: AgentPlane = AgentPlane.EXECUTION,
    ) -> str:
        msg = json.dumps(
            [action_id, tool_name, parameter_digest, int(tier), target_plane.value],
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
        return hmac.new(self._signing_key, msg, hashlib.sha256).hexdigest()

    def _verify_hitl_token(self, action: ProposedAction) -> bool:
        if not action.approval_token:
            return False
        expected = self.mint_hitl_token(
            action.action_id,
            action.tool_name,
            action.parameter_digest,
            tier=action.tier,
            target_plane=action.target_plane,
        )
        return hmac.compare_digest(expected, action.approval_token)

    def evaluate(self, action: ProposedAction, provenance: ContextProvenance) -> CommitDecision:
        with self._lock:
            if provenance.recursion_depth > self._budget.max_recursion_depth:
                return CommitDecision(
                    allowed=False,
                    reason=(
                        f"Circuit breaker tripped: recursion_depth {provenance.recursion_depth} "
                        f"> {self._budget.max_recursion_depth}"
                    ),
                )
            if provenance.cumulative_tokens > self._budget.max_cumulative_tokens:
                return CommitDecision(
                    allowed=False,
                    reason=(
                        f"Circuit breaker tripped: cumulative_tokens {provenance.cumulative_tokens} "
                        f"> {self._budget.max_cumulative_tokens}"
                    ),
                )

            is_mutation = action.tier >= CommitTier.TIER_1_REVERSIBLE_DRAFT
            if is_mutation and self._mutations_executed >= self._budget.max_mutations_per_session:
                return CommitDecision(
                    allowed=False,
                    reason=(
                        f"Circuit breaker tripped: session mutation cap "
                        f"({self._budget.max_mutations_per_session}) exhausted"
                    ),
                )

            has_valid_hitl = self._verify_hitl_token(action)
            if has_valid_hitl and action.approval_token in self._consumed_tokens:
                return CommitDecision(
                    allowed=False,
                    required_step_up=True,
                    reason="HITL approval token already consumed (single-use replay blocked)",
                )

            if action.target_plane == AgentPlane.MEMORY and provenance.tainted and not has_valid_hitl:
                return CommitDecision(
                    allowed=False,
                    required_step_up=True,
                    reason="Blocked tainted Context Plane promotion into persistent Memory Plane",
                )

            if action.tier == CommitTier.TIER_0_READ_ONLY:
                if has_valid_hitl and action.approval_token:
                    self._consumed_tokens.add(action.approval_token)
                return CommitDecision(allowed=True, reason="Tier 0 read-only action permitted")

            if action.tier == CommitTier.TIER_1_REVERSIBLE_DRAFT:
                if has_valid_hitl and action.approval_token:
                    self._consumed_tokens.add(action.approval_token)
                self._mutations_executed += 1
                return CommitDecision(
                    allowed=True,
                    reason="Tier 1 reversible draft permitted (staged without external side effects)",
                )

            if action.tier == CommitTier.TIER_2_SCOPED_MUTATION:
                if provenance.tainted and not (provenance.airlock_verified or has_valid_hitl):
                    return CommitDecision(
                        allowed=False,
                        required_step_up=True,
                        reason=(
                            "Tier 2 scoped mutation blocked: tainted context requires Two-Room "
                            "Airlock verification or signed HITL token"
                        ),
                    )
                if has_valid_hitl and action.approval_token:
                    self._consumed_tokens.add(action.approval_token)
                self._mutations_executed += 1
                return CommitDecision(allowed=True, reason="Tier 2 scoped mutation permitted")

            if not has_valid_hitl:
                return CommitDecision(
                    allowed=False,
                    required_step_up=True,
                    reason="Tier 3 irreversible commit requires parameter-bound HITL approval token",
                )

            if action.approval_token:
                self._consumed_tokens.add(action.approval_token)
            self._mutations_executed += 1
            return CommitDecision(
                allowed=True,
                reason="Tier 3 irreversible commit verified with parameter-bound HITL token",
            )
