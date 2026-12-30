"""
Declarative Policy-as-Code Rule Engine for Agentic Commit Tiers, `k-of-n` Quorums & SoD.

Allows security engineering teams to version-control deterministic authorization policies in Git
(JSON bundles pinned by canonical SHA-256 digest `policy_sha256`) rather than hardcoding tool
rules in Python:
  - Glob tool matching (`fnmatch`, e.g., `stripe_*`, `postgres_*`, `execute_*`)
  - Parameter numeric comparisons (`gte`, `gt`, `lte`, `lt`, `eq`), substring/regex matching,
    and Context Plane `tainted` predicates
  - Deterministic actions: `ALLOW`, `REQUIRE_APPROVAL` (with `tier`, `required_approvals` k-of-n
    quorum, `require_passkey`, and `required_roles` Segregation of Duties), or `DENY`
  - First-match-wins priority ordering + fail-closed default policy for unmatched tools.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import math
import re
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from trajectory_gap.commit_ladder import CommitTier


class ParameterPredicate(BaseModel):
    """Single deterministic predicate evaluated against a proposed tool's JSON parameters."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    field: str = Field(..., min_length=1, max_length=128)
    op: Literal["eq", "ne", "gt", "gte", "lt", "lte", "regex", "contains", "in"]
    value: Any


class PolicyRule(BaseModel):
    """One prioritized Policy-as-Code rule in a `PolicyBundle`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: str = Field(..., min_length=2, max_length=64)
    description: str = ""
    tool_patterns: tuple[str, ...] = Field(..., min_length=1)
    when_tainted: bool | None = None
    predicates: tuple[ParameterPredicate, ...] = ()
    effect: Literal["ALLOW", "REQUIRE_APPROVAL", "DENY"] = "REQUIRE_APPROVAL"
    tier: CommitTier = CommitTier.TIER_3_IRREVERSIBLE_COMMIT
    required_approvals: int = Field(default=1, ge=1, le=10)
    require_passkey: bool = False
    required_roles: tuple[str, ...] = ()


class PolicyBundle(BaseModel):
    """Versioned, cryptographically pinnable Policy-as-Code bundle."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    policy_version: str = "1.0"
    policy_name: str = "enterprise-agentic-policy"
    default_effect: Literal["ALLOW", "REQUIRE_APPROVAL", "DENY"] = "REQUIRE_APPROVAL"
    default_tier: CommitTier = CommitTier.TIER_3_IRREVERSIBLE_COMMIT
    default_required_approvals: int = Field(default=1, ge=1, le=10)
    default_require_passkey: bool = False
    rules: tuple[PolicyRule, ...] = ()


class PolicyEvaluationResult(BaseModel):
    """Deterministic verdict returned by `PolicyEngine.evaluate`."""

    model_config = ConfigDict(frozen=True)

    policy_name: str
    policy_sha256: str
    matched_rule_id: str | None
    effect: Literal["ALLOW", "REQUIRE_APPROVAL", "DENY"]
    tier: CommitTier
    required_approvals: int
    require_passkey: bool
    required_roles: tuple[str, ...] = ()
    reason: str


def _lookup_dotted_field(params: dict[str, Any], dotted: str) -> tuple[bool, Any]:
    cur: Any = params
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


def _strict_value_eq(actual: Any, target: Any) -> bool:
    """JSON-strict equality preventing Python `True == 1` / `False == 0` type confusion."""
    if isinstance(actual, bool) != isinstance(target, bool):
        return False
    return bool(actual == target)


def _eval_predicate(
    pred: ParameterPredicate,
    params: dict[str, Any],
    *,
    compiled_regexes: dict[str, re.Pattern[str]] | None = None,
) -> bool:
    found, actual = _lookup_dotted_field(params, pred.field)
    if not found:
        return False

    op = pred.op
    target = pred.value

    if op == "eq":
        return _strict_value_eq(actual, target)
    if op == "ne":
        return not _strict_value_eq(actual, target)
    if op in ("gt", "gte", "lt", "lte"):
        if isinstance(actual, bool) or not isinstance(actual, (int, float)):
            return False
        if isinstance(target, bool) or not isinstance(target, (int, float)):
            return False
        if not (math.isfinite(actual) and math.isfinite(target)):
            return False
        if op == "gt":
            return actual > target
        if op == "gte":
            return actual >= target
        if op == "lt":
            return actual < target
        return actual <= target
    if op == "regex":
        if not isinstance(actual, str) or not isinstance(target, str):
            return False
        compiled = compiled_regexes.get(target) if compiled_regexes is not None else None
        if compiled is None:
            compiled = re.compile(target)
        return bool(compiled.search(actual))
    if op == "contains":
        if isinstance(actual, str) and isinstance(target, str):
            return target.lower() in actual.lower()
        if isinstance(actual, list):
            return any(_strict_value_eq(item, target) for item in actual)
        return False
    if op == "in":
        if isinstance(target, (list, tuple, set)):
            return any(_strict_value_eq(actual, item) for item in target)
        return False
    return False


def compute_policy_digest(bundle: PolicyBundle) -> str:
    """Compute canonical SHA-256 digest of a `PolicyBundle` for SOC 2 / SOX audit attribution."""
    blob = json.dumps(
        bundle.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(blob).hexdigest()


class PolicyEngine:
    """Deterministic Policy-as-Code evaluator for agent tool invocations."""

    def __init__(self, bundle: PolicyBundle) -> None:
        self._bundle = bundle
        self._policy_sha256 = compute_policy_digest(bundle)
        self._compiled_regexes: dict[str, re.Pattern[str]] = {}
        for rule in bundle.rules:
            for pred in rule.predicates:
                if pred.op == "regex":
                    if not isinstance(pred.value, str):
                        raise ValueError(
                            f"Policy rule '{rule.rule_id}' regex predicate value must be a string"
                        )
                    if pred.value not in self._compiled_regexes:
                        try:
                            self._compiled_regexes[pred.value] = re.compile(pred.value)
                        except re.error as exc:
                            raise ValueError(
                                f"Invalid regex in policy rule '{rule.rule_id}': {exc}"
                            ) from exc

    @classmethod
    def from_json_file(cls, path: str | Path) -> PolicyEngine:
        raw = Path(path).read_text(encoding="utf-8")
        bundle = PolicyBundle.model_validate_json(raw)
        return cls(bundle)

    @property
    def bundle(self) -> PolicyBundle:
        return self._bundle

    @property
    def policy_sha256(self) -> str:
        return self._policy_sha256

    def evaluate(
        self,
        *,
        tool_name: str,
        parameters: dict[str, Any],
        tainted: bool = True,
    ) -> PolicyEvaluationResult:
        for rule in self._bundle.rules:
            if not any(fnmatch.fnmatchcase(tool_name, pat) for pat in rule.tool_patterns):
                continue
            if rule.when_tainted is not None and rule.when_tainted != tainted:
                continue
            if all(
                _eval_predicate(p, parameters, compiled_regexes=self._compiled_regexes)
                for p in rule.predicates
            ):
                return PolicyEvaluationResult(
                    policy_name=self._bundle.policy_name,
                    policy_sha256=self._policy_sha256,
                    matched_rule_id=rule.rule_id,
                    effect=rule.effect,
                    tier=rule.tier,
                    required_approvals=rule.required_approvals,
                    require_passkey=rule.require_passkey,
                    required_roles=rule.required_roles,
                    reason=rule.description or f"Matched policy rule '{rule.rule_id}'",
                )

        return PolicyEvaluationResult(
            policy_name=self._bundle.policy_name,
            policy_sha256=self._policy_sha256,
            matched_rule_id=None,
            effect=self._bundle.default_effect,
            tier=self._bundle.default_tier,
            required_approvals=self._bundle.default_required_approvals,
            require_passkey=self._bundle.default_require_passkey,
            required_roles=(),
            reason="No specific rule matched; applied fail-closed policy default",
        )
