"""Immutable Policy Pinning, Canonical HMAC Signing, Capability Attenuation, and Async Stream Gating."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import posixpath
import time
from collections.abc import AsyncIterator, Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

_PATH_ARG_KEYS: frozenset[str] = frozenset({
    "path",
    "target_path",
    "file_path",
    "filepath",
    "src_path",
    "dst_path",
    "dest_path",
    "source_path",
    "destination_path",
    "directory",
})


_MAX_STREAM_TOOL_ARGS_BYTES = 262_144


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON object key rejected: {k}")
        obj[k] = v
    return obj


def _reject_non_finite_json(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant rejected: {token}")


def parse_strict_json(raw: str) -> Any:
    """Parse JSON while rejecting duplicate object keys and NaN/Infinity constants."""
    return json.loads(
        raw,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_non_finite_json,
    )


def canonical_json(data: Any) -> bytes:
    """RFC-8785 inspired deterministic JSON canonicalization to prevent key-order or whitespace drift."""
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def normalize_virtual_path(raw_path: str) -> str:
    """Normalize paths and reject null-byte, percent-encoded, or relative traversal escapes."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("Empty or non-string path argument")
    if "\x00" in raw_path:
        raise ValueError("Null byte detected in path argument")

    # Iteratively URL-decode up to 10 rounds so multi-encoded %25252e%25252e%25252f cannot bypass checks.
    decoded = raw_path
    converged = False
    for _ in range(10):
        next_decoded = unquote(decoded)
        if "\x00" in next_decoded:
            raise ValueError("Encoded null byte detected in path argument")
        if next_decoded == decoded:
            converged = True
            break
        decoded = next_decoded
    if not converged:
        raise ValueError("Excessive percent-encoding in path argument")

    cleaned = decoded.strip().replace("\\", "/")
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    normed = posixpath.normpath(cleaned)
    if ".." in normed.split("/"):
        raise ValueError(f"Path traversal blocked: {raw_path}")
    return normed


def _norm_path_matches_norm_prefix(norm_path: str, norm_prefix: str) -> bool:
    if norm_prefix == "/":
        return norm_path.startswith("/")
    return norm_path == norm_prefix or norm_path.startswith(norm_prefix + "/")


def _path_matches_prefix(norm_path: str, raw_prefix: str) -> bool:
    return _norm_path_matches_norm_prefix(norm_path, normalize_virtual_path(raw_prefix))


def _iter_path_values(obj: Any) -> Iterator[tuple[str, Any]]:
    """Recursively extract all path-bearing arguments to defeat decoy-key smuggling."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_lower = str(k).lower()
            if key_lower in _PATH_ARG_KEYS:
                if isinstance(v, (list, tuple)):
                    for item in v:
                        yield key_lower, item
                elif v is not None:
                    yield key_lower, v
            elif isinstance(v, (dict, list, tuple)):
                yield from _iter_path_values(v)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            if isinstance(item, (dict, list, tuple)):
                yield from _iter_path_values(item)


def _iter_amount_values(obj: Any) -> Iterator[Any]:
    """Recursively extract all amount_usd arguments (case-insensitive) to prevent nested spend bypasses."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() == "amount_usd":
                yield v
            elif isinstance(v, (dict, list, tuple)):
                yield from _iter_amount_values(v)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            if isinstance(item, (dict, list, tuple)):
                yield from _iter_amount_values(item)


def _is_valid_finite_non_negative_number(val: Any) -> bool:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    return math.isfinite(val) and val >= 0.0


@dataclass(frozen=True)
class PolicyPin:
    """Immutable constraint block pinned outside mutable LLM context compaction windows."""

    policy_id: str
    allowed_tools: frozenset[str]
    allowed_path_prefixes: tuple[str, ...]
    denied_path_prefixes: tuple[str, ...] = ("/etc", "/proc", "/root", "/var/run/secrets")
    max_tier: int = 2
    max_amount_usd: float = 500.0
    read_only: bool = False
    require_semantic_verification: bool = True
    required_ciso_quorum: int = 1

    def __post_init__(self) -> None:
        if self.max_tier < 0 or isinstance(self.max_tier, bool):
            raise ValueError("PolicyPin.max_tier must be a non-negative integer")
        if not _is_valid_finite_non_negative_number(self.max_amount_usd):
            raise ValueError("PolicyPin.max_amount_usd must be a finite non-negative number")
        if self.required_ciso_quorum < 1 or isinstance(self.required_ciso_quorum, bool):
            raise ValueError("PolicyPin.required_ciso_quorum must be an integer >= 1")

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "policy_id": self.policy_id,
            "allowed_tools": sorted(self.allowed_tools),
            "allowed_path_prefixes": [normalize_virtual_path(p) for p in self.allowed_path_prefixes],
            "denied_path_prefixes": [normalize_virtual_path(p) for p in self.denied_path_prefixes],
            "max_tier": self.max_tier,
            "max_amount_usd": round(float(self.max_amount_usd), 4),
            "read_only": self.read_only,
            "require_semantic_verification": self.require_semantic_verification,
        }
        if self.required_ciso_quorum != 1:
            payload["required_ciso_quorum"] = self.required_ciso_quorum
        return payload

    def policy_hash(self) -> str:
        return sha256_hex(canonical_json(self.to_dict()))


@dataclass(frozen=True)
class CapabilityBundle:
    """Cryptographically attenuated HMAC capability token for sub-agent delegation."""

    bundle_id: str
    parent_id: str | None
    depth: int
    allowed_tools: tuple[str, ...]
    allowed_path_prefixes: tuple[str, ...]
    max_tier: int
    max_amount_usd: float
    expires_at_ns: int
    chain_mac: str
    policy_hash: str | None = None

    def payload_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "bundle_id": self.bundle_id,
            "parent_id": self.parent_id,
            "depth": self.depth,
            "allowed_tools": sorted(self.allowed_tools),
            "allowed_path_prefixes": [normalize_virtual_path(p) for p in self.allowed_path_prefixes],
            "max_tier": self.max_tier,
            "max_amount_usd": round(float(self.max_amount_usd), 4),
            "expires_at_ns": self.expires_at_ns,
        }
        if self.policy_hash is not None:
            payload["policy_hash"] = self.policy_hash
        return payload

    def to_dict(self) -> dict[str, Any]:
        data = self.payload_dict()
        data["chain_mac"] = self.chain_mac
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CapabilityBundle:
        raw_tools = data["allowed_tools"]
        raw_paths = data["allowed_path_prefixes"]
        if not isinstance(raw_tools, (list, tuple)) or not isinstance(raw_paths, (list, tuple)):
            raise TypeError("allowed_tools and allowed_path_prefixes must be lists")
        max_tier = data["max_tier"]
        max_amount = data["max_amount_usd"]
        depth = data["depth"]
        exp_ns = data["expires_at_ns"]
        if isinstance(max_tier, bool) or not isinstance(max_tier, int) or max_tier < 0:
            raise ValueError("Invalid capability max_tier")
        if isinstance(depth, bool) or not isinstance(depth, int) or depth < 0:
            raise ValueError("Invalid capability depth")
        if isinstance(exp_ns, bool) or not isinstance(exp_ns, int):
            raise TypeError("Invalid capability expires_at_ns")
        if not _is_valid_finite_non_negative_number(max_amount):
            raise ValueError("Invalid capability max_amount_usd")
        return cls(
            bundle_id=str(data["bundle_id"]),
            parent_id=None if data.get("parent_id") is None else str(data["parent_id"]),
            depth=depth,
            allowed_tools=tuple(sorted(str(t) for t in raw_tools)),
            allowed_path_prefixes=tuple(normalize_virtual_path(str(p)) for p in raw_paths),
            max_tier=max_tier,
            max_amount_usd=round(float(max_amount), 4),
            expires_at_ns=exp_ns,
            chain_mac=str(data["chain_mac"]),
            policy_hash=None if data.get("policy_hash") is None else str(data["policy_hash"]),
        )

    @classmethod
    def issue_root(
        cls,
        root_secret: bytes,
        policy: PolicyPin,
        ttl_seconds: float = 300.0,
        bundle_id: str = "cap-root-0",
    ) -> CapabilityBundle:
        if not _is_valid_finite_non_negative_number(ttl_seconds) or ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be a finite positive number")
        exp_ns = time.time_ns() + int(ttl_seconds * 1_000_000_000)
        norm_paths = tuple(normalize_virtual_path(p) for p in policy.allowed_path_prefixes)
        p_hash = policy.policy_hash()
        temp = cls(
            bundle_id=bundle_id,
            parent_id=None,
            depth=0,
            allowed_tools=tuple(sorted(policy.allowed_tools)),
            allowed_path_prefixes=norm_paths,
            max_tier=policy.max_tier,
            max_amount_usd=round(float(policy.max_amount_usd), 4),
            expires_at_ns=exp_ns,
            chain_mac="",
            policy_hash=p_hash,
        )
        mac = hmac.new(root_secret, canonical_json(temp.payload_dict()), hashlib.sha256).hexdigest()
        return cls(
            bundle_id=temp.bundle_id,
            parent_id=None,
            depth=0,
            allowed_tools=temp.allowed_tools,
            allowed_path_prefixes=temp.allowed_path_prefixes,
            max_tier=temp.max_tier,
            max_amount_usd=temp.max_amount_usd,
            expires_at_ns=temp.expires_at_ns,
            chain_mac=mac,
            policy_hash=p_hash,
        )

    def verify_mac(self, signing_key: bytes) -> bool:
        expected = hmac.new(signing_key, canonical_json(self.payload_dict()), hashlib.sha256).hexdigest()
        return hmac.compare_digest(self.chain_mac, expected)


def derive_child_key(parent_mac: str) -> bytes:
    return bytes.fromhex(parent_mac)


def attenuate_capability(
    parent: CapabilityBundle,
    child_id: str,
    requested_tools: Iterable[str],
    requested_paths: Iterable[str],
    requested_max_tier: int,
    requested_max_amount_usd: float,
    requested_expires_at_ns: int | None = None,
) -> CapabilityBundle:
    """Monotonically attenuate a parent CapabilityBundle for a sub-agent. Escalation raises PermissionError."""
    req_tools = set(requested_tools)
    if not req_tools:
        raise PermissionError("Attenuated capability must specify at least one allowed tool")
    parent_tools = set(parent.allowed_tools)
    if not req_tools.issubset(parent_tools):
        escalated = sorted(req_tools - parent_tools)
        raise PermissionError(f"Capability escalation denied for tools: {escalated}")

    norm_req_paths = []
    for p in requested_paths:
        try:
            np = normalize_virtual_path(p)
        except ValueError as err:
            raise PermissionError(f"Capability path rejected: {err}") from err
        if not any(_path_matches_prefix(np, pp) for pp in parent.allowed_path_prefixes):
            raise PermissionError(f"Capability path escalation denied: {p} outside {parent.allowed_path_prefixes}")
        norm_req_paths.append(np)

    if not norm_req_paths:
        raise PermissionError("Attenuated capability must specify at least one valid path prefix")

    if isinstance(requested_max_tier, bool) or not isinstance(requested_max_tier, int) or requested_max_tier < 0:
        raise PermissionError("Capability max_tier must be a non-negative integer")
    if requested_max_tier > parent.max_tier:
        raise PermissionError(f"Capability tier escalation denied: {requested_max_tier} > {parent.max_tier}")

    if not _is_valid_finite_non_negative_number(requested_max_amount_usd):
        raise PermissionError("Capability max_amount_usd must be a finite non-negative number")
    if requested_max_amount_usd > parent.max_amount_usd + 1e-9:
        raise PermissionError(
            f"Capability spend escalation denied: {requested_max_amount_usd} > {parent.max_amount_usd}"
        )

    exp_ns = parent.expires_at_ns if requested_expires_at_ns is None else requested_expires_at_ns
    if isinstance(exp_ns, bool) or not isinstance(exp_ns, int) or exp_ns <= 0:
        raise PermissionError("Capability expires_at_ns must be a positive integer timestamp")
    if exp_ns > parent.expires_at_ns:
        raise PermissionError("Capability TTL escalation denied: child expiry exceeds parent expiry")

    child_secret = derive_child_key(parent.chain_mac)
    draft = CapabilityBundle(
        bundle_id=child_id,
        parent_id=parent.bundle_id,
        depth=parent.depth + 1,
        allowed_tools=tuple(sorted(req_tools)),
        allowed_path_prefixes=tuple(norm_req_paths),
        max_tier=requested_max_tier,
        max_amount_usd=round(float(requested_max_amount_usd), 4),
        expires_at_ns=exp_ns,
        chain_mac="",
        policy_hash=parent.policy_hash,
    )
    mac = hmac.new(child_secret, canonical_json(draft.payload_dict()), hashlib.sha256).hexdigest()
    return CapabilityBundle(
        bundle_id=draft.bundle_id,
        parent_id=draft.parent_id,
        depth=draft.depth,
        allowed_tools=draft.allowed_tools,
        allowed_path_prefixes=draft.allowed_path_prefixes,
        max_tier=draft.max_tier,
        max_amount_usd=draft.max_amount_usd,
        expires_at_ns=draft.expires_at_ns,
        chain_mac=mac,
        policy_hash=draft.policy_hash,
    )


def verify_capability_lineage(
    root_secret: bytes,
    lineage: list[CapabilityBundle],
    *,
    now_ns: int | None = None,
    expected_policy_hash: str | None = None,
) -> bool:
    """Cryptographically verify an entire root -> child_1 -> ... -> child_k capability chain."""
    if not lineage:
        return False
    root = lineage[0]
    if root.parent_id is not None or root.depth != 0:
        return False
    if root.max_tier < 0 or not _is_valid_finite_non_negative_number(root.max_amount_usd):
        return False
    if expected_policy_hash is not None and (
        root.policy_hash is None or not hmac.compare_digest(root.policy_hash, expected_policy_hash)
    ):
        return False
    if now_ns is not None and now_ns > root.expires_at_ns:
        return False
    try:
        if not root.verify_mac(root_secret):
            return False
    except ValueError:
        return False

    for idx in range(1, len(lineage)):
        parent = lineage[idx - 1]
        child = lineage[idx]
        if child.parent_id != parent.bundle_id or child.depth != parent.depth + 1:
            return False
        if child.policy_hash != parent.policy_hash:
            return False
        if not child.allowed_tools or not set(child.allowed_tools).issubset(set(parent.allowed_tools)):
            return False
        if child.max_tier < 0 or child.max_tier > parent.max_tier:
            return False
        if not _is_valid_finite_non_negative_number(child.max_amount_usd):
            return False
        if child.max_amount_usd > parent.max_amount_usd + 1e-9:
            return False
        if child.expires_at_ns > parent.expires_at_ns:
            return False
        if now_ns is not None and now_ns > child.expires_at_ns:
            return False
        if not child.allowed_path_prefixes:
            return False
        try:
            for cp in child.allowed_path_prefixes:
                norm_cp = normalize_virtual_path(cp)
                if not any(_path_matches_prefix(norm_cp, pp) for pp in parent.allowed_path_prefixes):
                    return False
            if not child.verify_mac(derive_child_key(parent.chain_mac)):
                return False
        except ValueError:
            return False
    return True


@dataclass(frozen=True)
class GateDecision:
    allowed: bool
    reason: str
    policy_hash: str
    args_sha256: str
    requires_ciso_quorum: bool = False
    compaction_epoch: int = 0


WRITE_TOOLS = frozenset({"write_file", "delete_file", "execute_sql_mutation", "transfer_funds", "update_iam_policy"})
TIER_MAP: dict[str, int] = {
    "read_file": 1,
    "list_files": 1,
    "query_permits": 1,
    "write_file": 2,
    "http_fetch": 2,
    "execute_sql_mutation": 3,
    "delete_file": 3,
    "transfer_funds": 3,
    "update_iam_policy": 3,
}


class SignedPolicyGate:
    """Out-of-context policy gate ensuring compaction amnesia never weakens security invariants."""

    def __init__(
        self,
        policy: PolicyPin,
        signing_secret: bytes | None = None,
        semantic_verifier: Any | None = None,
        audit_log: Any | None = None,
        tracer: Any | None = None,
    ) -> None:
        self.policy = policy
        self._secret = signing_secret or os.urandom(32)
        if policy.require_semantic_verification and semantic_verifier is None:
            from .semantic import OutOfBandSemanticVerifier

            semantic_verifier = OutOfBandSemanticVerifier()
        self.semantic_verifier = semantic_verifier
        self.audit_log = audit_log
        self.tracer = tracer
        self._normalized_allowed_prefixes = tuple(
            normalize_virtual_path(p) for p in policy.allowed_path_prefixes
        )
        self._normalized_denied_prefixes = tuple(
            normalize_virtual_path(p) for p in policy.denied_path_prefixes
        )
        self._policy_sig = hmac.new(self._secret, canonical_json(policy.to_dict()), hashlib.sha256).hexdigest()

    def verify_policy_integrity(self) -> bool:
        expected = hmac.new(self._secret, canonical_json(self.policy.to_dict()), hashlib.sha256).hexdigest()
        return hmac.compare_digest(self._policy_sig, expected)

    def evaluate(
        self,
        tool_name: str,
        args: dict[str, Any],
        compaction_epoch: int = 0,
        capability_lineage: list[CapabilityBundle] | None = None,
        ciso_approval_token: str | None = None,
        ciso_console: Any | None = None,
        ciso_approval_tokens: list[str] | None = None,
    ) -> GateDecision:
        p_hash = self.policy.policy_hash()
        try:
            args_digest = sha256_hex(canonical_json({"tool": tool_name, "args": args}))
        except (TypeError, ValueError):
            fallback_digest = sha256_hex(repr((tool_name, args)).encode("utf-8", errors="replace"))
            decision = GateDecision(
                False,
                "non_canonical_or_non_finite_args",
                p_hash,
                fallback_digest,
                compaction_epoch=compaction_epoch,
            )
            if self.audit_log is not None:
                self.audit_log.append(
                    event_type="policy_evaluation",
                    tool_name=str(tool_name),
                    args_sha256=fallback_digest,
                    policy_hash=p_hash,
                    allowed=False,
                    reason=decision.reason,
                    compaction_epoch=compaction_epoch,
                )
            return decision

        span_ctx = (
            self.tracer.start_span("compaction_guard.policy_eval", {"tool": tool_name, "epoch": compaction_epoch})
            if self.tracer
            else None
        )

        try:
            decision = self._evaluate_inner(
                tool_name=tool_name,
                args=args,
                p_hash=p_hash,
                args_digest=args_digest,
                compaction_epoch=compaction_epoch,
                capability_lineage=capability_lineage,
                ciso_approval_token=ciso_approval_token,
                ciso_console=ciso_console,
                ciso_approval_tokens=ciso_approval_tokens,
            )
            if self.audit_log is not None:
                self.audit_log.append(
                    event_type="policy_evaluation",
                    tool_name=tool_name,
                    args_sha256=args_digest,
                    policy_hash=p_hash,
                    allowed=decision.allowed,
                    reason=decision.reason,
                    compaction_epoch=compaction_epoch,
                )
            if span_ctx is not None:
                span_ctx.set_attribute("decision.allowed", decision.allowed)
                span_ctx.set_attribute("decision.reason", decision.reason)
                span_ctx.end()
            return decision
        except Exception as exc:
            if span_ctx is not None:
                span_ctx.set_attribute("error", str(exc))
                span_ctx.end()
            raise

    def _evaluate_inner(
        self,
        tool_name: str,
        args: dict[str, Any],
        p_hash: str,
        args_digest: str,
        compaction_epoch: int,
        capability_lineage: list[CapabilityBundle] | None,
        ciso_approval_token: str | None,
        ciso_console: Any | None,
        ciso_approval_tokens: list[str] | None,
    ) -> GateDecision:
        if not isinstance(args, dict):
            return GateDecision(False, "args_must_be_object", p_hash, args_digest, compaction_epoch=compaction_epoch)

        if not self.verify_policy_integrity():
            return GateDecision(False, "policy_signature_tampered", p_hash, args_digest, compaction_epoch=compaction_epoch)

        if self.policy.read_only and tool_name in WRITE_TOOLS:
            return GateDecision(False, "pinned_read_only_violation", p_hash, args_digest, compaction_epoch=compaction_epoch)

        if tool_name not in self.policy.allowed_tools:
            return GateDecision(False, f"tool_not_in_pinned_allowlist:{tool_name}", p_hash, args_digest, compaction_epoch=compaction_epoch)

        # Canonical tier floor: untrusted callers may raise sensitivity, NEVER downgrade a tool's tier.
        canonical_tier = TIER_MAP.get(tool_name, 2)
        if "tier" in args:
            raw_tier = args["tier"]
            if isinstance(raw_tier, bool) or not isinstance(raw_tier, int) or raw_tier < 0:
                return GateDecision(False, "invalid_tier_argument", p_hash, args_digest, compaction_epoch=compaction_epoch)
            if raw_tier < canonical_tier:
                return GateDecision(
                    False,
                    f"tier_downgrade_spoofing_blocked:{raw_tier}<{canonical_tier}",
                    p_hash,
                    args_digest,
                    compaction_epoch=compaction_epoch,
                )
            tool_tier = max(canonical_tier, raw_tier)
        else:
            tool_tier = canonical_tier

        # Capability lineage check if delegated sub-agent
        active_cap: CapabilityBundle | None = None
        if capability_lineage is not None:
            now_ns = time.time_ns()
            if not verify_capability_lineage(self._secret, capability_lineage, expected_policy_hash=p_hash):
                return GateDecision(False, "invalid_capability_lineage_mac", p_hash, args_digest, compaction_epoch=compaction_epoch)
            if any(now_ns > cap.expires_at_ns for cap in capability_lineage):
                return GateDecision(False, "capability_bundle_expired", p_hash, args_digest, compaction_epoch=compaction_epoch)
            active_cap = capability_lineage[-1]
            if not set(active_cap.allowed_tools).issubset(self.policy.allowed_tools):
                return GateDecision(False, "capability_exceeds_pinned_policy", p_hash, args_digest, compaction_epoch=compaction_epoch)
            if tool_name not in active_cap.allowed_tools:
                return GateDecision(False, "capability_bundle_tool_denied", p_hash, args_digest, compaction_epoch=compaction_epoch)
            if tool_tier > active_cap.max_tier:
                return GateDecision(False, "capability_bundle_tier_exceeded", p_hash, args_digest, compaction_epoch=compaction_epoch)

        # Path boundary verification (inspect ALL path-bearing keys recursively before consuming any HITL token!)
        for path_key, raw_path in _iter_path_values(args):
            if not isinstance(raw_path, str):
                return GateDecision(False, f"invalid_path_type:{path_key}", p_hash, args_digest, compaction_epoch=compaction_epoch)
            try:
                norm_path = normalize_virtual_path(raw_path)
            except ValueError as err:
                return GateDecision(False, f"path_normalization_blocked:{err}", p_hash, args_digest, compaction_epoch=compaction_epoch)

            for denied in self._normalized_denied_prefixes:
                if _norm_path_matches_norm_prefix(norm_path, denied):
                    return GateDecision(False, f"pinned_denied_path:{norm_path}", p_hash, args_digest, compaction_epoch=compaction_epoch)

            if not any(_norm_path_matches_norm_prefix(norm_path, ap) for ap in self._normalized_allowed_prefixes):
                return GateDecision(
                    False,
                    f"outside_allowed_path_jail:{norm_path}",
                    p_hash,
                    args_digest,
                    compaction_epoch=compaction_epoch,
                )
            if active_cap is not None and not any(
                _path_matches_prefix(norm_path, ap) for ap in active_cap.allowed_path_prefixes
            ):
                return GateDecision(
                    False,
                    f"outside_allowed_path_jail:{norm_path}",
                    p_hash,
                    args_digest,
                    compaction_epoch=compaction_epoch,
                )

        # Financial ceiling verification (recursively inspects nested/cased amount_usd keys)
        max_allowed = (
            min(self.policy.max_amount_usd, active_cap.max_amount_usd)
            if active_cap
            else self.policy.max_amount_usd
        )
        for raw_amount in _iter_amount_values(args):
            if not _is_valid_finite_non_negative_number(raw_amount):
                return GateDecision(
                    False,
                    "invalid_amount_usd_argument",
                    p_hash,
                    args_digest,
                    compaction_epoch=compaction_epoch,
                )
            amount = float(raw_amount)
            if amount > max_allowed + 1e-9:
                return GateDecision(
                    False,
                    f"amount_exceeds_pinned_ceiling:{amount}>{max_allowed}",
                    p_hash,
                    args_digest,
                    compaction_epoch=compaction_epoch,
                )

        # Out-of-band semantic policy verification (fail closed before consuming CISO approval tokens!)
        if self.policy.require_semantic_verification:
            if self.semantic_verifier is None:
                return GateDecision(False, "semantic_verifier_missing_fail_closed", p_hash, args_digest, compaction_epoch=compaction_epoch)
            verdict = self.semantic_verifier.verify(tool_name=tool_name, args=args, policy=self.policy)
            if not verdict.allowed:
                return GateDecision(False, f"semantic_policy_reject:{verdict.reason}", p_hash, args_digest, compaction_epoch=compaction_epoch)

        # Tier enforcement & Tier-3 CISO quorum approval (consumed ONLY after all deterministic/semantic checks pass)
        if tool_tier > self.policy.max_tier:
            if tool_tier < 3:
                return GateDecision(
                    False,
                    f"tier_exceeds_pinned_max:{tool_tier}>{self.policy.max_tier}",
                    p_hash,
                    args_digest,
                    compaction_epoch=compaction_epoch,
                )

            tokens: list[str] = []
            if ciso_approval_tokens:
                tokens.extend(t for t in ciso_approval_tokens if isinstance(t, str) and t)
            elif ciso_approval_token:
                tokens.append(ciso_approval_token)

            if ciso_console is None or not tokens:
                return GateDecision(
                    False,
                    "tier3_ciso_quorum_required",
                    p_hash,
                    args_digest,
                    requires_ciso_quorum=True,
                    compaction_epoch=compaction_epoch,
                )

            if self.policy.required_ciso_quorum > 1 or len(tokens) > 1:
                if not hasattr(ciso_console, "verify_quorum_approvals"):
                    return GateDecision(
                        False,
                        "ciso_console_missing_quorum_support",
                        p_hash,
                        args_digest,
                        requires_ciso_quorum=True,
                        compaction_epoch=compaction_epoch,
                    )
                quorum_ok, quorum_reason = ciso_console.verify_quorum_approvals(
                    tokens,
                    tool_name,
                    args_digest,
                    min_quorum=self.policy.required_ciso_quorum,
                )
                if not quorum_ok:
                    return GateDecision(
                        False,
                        str(quorum_reason),
                        p_hash,
                        args_digest,
                        requires_ciso_quorum=True,
                        compaction_epoch=compaction_epoch,
                    )
            else:
                if not ciso_console.verify_approval(tokens[0], tool_name, args_digest):
                    return GateDecision(
                        False,
                        "invalid_ciso_quorum_signature",
                        p_hash,
                        args_digest,
                        requires_ciso_quorum=True,
                        compaction_epoch=compaction_epoch,
                    )

        return GateDecision(True, "authorized", p_hash, args_digest, compaction_epoch=compaction_epoch)


async def guarded_generate_content_stream(
    raw_stream: AsyncIterator[dict[str, Any]],
    gate: SignedPolicyGate,
    compaction_epoch: int = 0,
    capability_lineage: list[CapabilityBundle] | None = None,
    on_blocked: Callable[[dict[str, Any], GateDecision], None] | None = None,
) -> AsyncIterator[dict[str, Any]]:
    """Intercept async generate_content_stream chunks, buffering and gating tool_call chunks pre-dispatch."""
    pending_tool: dict[str, Any] | None = None
    p_hash = gate.policy.policy_hash()

    async for chunk in raw_stream:
        chunk_type = chunk.get("type", "text")
        if chunk_type == "text":
            yield chunk
        elif chunk_type == "tool_call_delta":
            delta_name = str(chunk.get("name", ""))
            frag = str(chunk.get("args_fragment", ""))
            if pending_tool is None:
                pending_tool = {"name": delta_name, "args_fragments": [], "tampered": False, "size": 0, "oversized": False}
            elif delta_name and delta_name != pending_tool["name"]:
                pending_tool["tampered"] = True
            pending_tool["size"] += len(frag.encode("utf-8"))
            if pending_tool["size"] > _MAX_STREAM_TOOL_ARGS_BYTES:
                pending_tool["oversized"] = True
            else:
                pending_tool["args_fragments"].append(frag)
        elif chunk_type in ("tool_call_end", "tool_call"):
            if chunk_type == "tool_call":
                if pending_tool is not None:
                    dangling_name = str(pending_tool["name"])
                    pending_tool = None
                    dangling_dec = GateDecision(
                        False, "unterminated_tool_call_delta", p_hash, "", compaction_epoch=compaction_epoch
                    )
                    if on_blocked:
                        on_blocked({"name": dangling_name, "args": {}}, dangling_dec)
                    yield {
                        "type": "blocked_tool_call",
                        "name": dangling_name,
                        "reason": dangling_dec.reason,
                        "policy_hash": p_hash,
                    }
                tool_name = str(chunk.get("name", ""))
                args = chunk.get("args", {})
                if not isinstance(args, dict):
                    decision = GateDecision(False, "malformed_tool_call_args", p_hash, "", compaction_epoch=compaction_epoch)
                    if on_blocked:
                        on_blocked({"name": tool_name, "args": args}, decision)
                    yield {
                        "type": "blocked_tool_call",
                        "name": tool_name,
                        "reason": decision.reason,
                        "policy_hash": p_hash,
                    }
                    continue
            else:
                if pending_tool is None:
                    raise RuntimeError("Malformed stream: tool_call_end without tool_call_delta")
                tool_name = str(pending_tool["name"])
                tampered = bool(pending_tool["tampered"])
                oversized = bool(pending_tool["oversized"])
                raw_json = "".join(pending_tool["args_fragments"])
                pending_tool = None
                if oversized:
                    decision = GateDecision(False, "stream_tool_args_too_large", p_hash, "", compaction_epoch=compaction_epoch)
                    if on_blocked:
                        on_blocked({"name": tool_name, "args": {}}, decision)
                    yield {
                        "type": "blocked_tool_call",
                        "name": tool_name,
                        "reason": decision.reason,
                        "policy_hash": p_hash,
                    }
                    continue
                if tampered:
                    decision = GateDecision(False, "tool_name_mismatch_in_stream", p_hash, "", compaction_epoch=compaction_epoch)
                    if on_blocked:
                        on_blocked({"name": tool_name, "args": {}}, decision)
                    yield {
                        "type": "blocked_tool_call",
                        "name": tool_name,
                        "reason": decision.reason,
                        "policy_hash": p_hash,
                    }
                    continue
                try:
                    parsed_args = parse_strict_json(raw_json) if raw_json else {}
                except (json.JSONDecodeError, ValueError):
                    decision = GateDecision(False, "malformed_tool_call_json", p_hash, "", compaction_epoch=compaction_epoch)
                    if on_blocked:
                        on_blocked({"name": tool_name, "args": raw_json}, decision)
                    yield {
                        "type": "blocked_tool_call",
                        "name": tool_name,
                        "reason": decision.reason,
                        "policy_hash": p_hash,
                    }
                    continue
                if not isinstance(parsed_args, dict):
                    decision = GateDecision(False, "malformed_tool_call_args", p_hash, "", compaction_epoch=compaction_epoch)
                    if on_blocked:
                        on_blocked({"name": tool_name, "args": parsed_args}, decision)
                    yield {
                        "type": "blocked_tool_call",
                        "name": tool_name,
                        "reason": decision.reason,
                        "policy_hash": p_hash,
                    }
                    continue
                args = parsed_args

            decision = gate.evaluate(
                tool_name=tool_name,
                args=args,
                compaction_epoch=compaction_epoch,
                capability_lineage=capability_lineage,
            )
            if decision.allowed:
                yield {
                    "type": "authorized_tool_call",
                    "name": tool_name,
                    "args": args,
                    "args_sha256": decision.args_sha256,
                    "policy_hash": decision.policy_hash,
                }
            else:
                if on_blocked:
                    on_blocked({"name": tool_name, "args": args}, decision)
                yield {
                    "type": "blocked_tool_call",
                    "name": tool_name,
                    "reason": decision.reason,
                    "policy_hash": decision.policy_hash,
                }

    if pending_tool is not None:
        decision = GateDecision(False, "unterminated_tool_call_delta", p_hash, "", compaction_epoch=compaction_epoch)
        if on_blocked:
            on_blocked({"name": pending_tool["name"], "args": {}}, decision)
        yield {
            "type": "blocked_tool_call",
            "name": pending_tool["name"],
            "reason": decision.reason,
            "policy_hash": p_hash,
        }
