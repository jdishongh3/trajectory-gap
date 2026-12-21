"""Immutable Policy Pinning, Canonical HMAC Signing, Capability Attenuation, and Async Stream Gating."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import posixpath
import time
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Callable, Dict, FrozenSet, Iterable, List, Optional, Tuple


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
    """Normalize paths and reject null-byte or relative traversal escapes."""
    if "\x00" in raw_path:
        raise ValueError("Null byte detected in path argument")
    cleaned = raw_path.strip().replace("\\", "/")
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    normed = posixpath.normpath(cleaned)
    if ".." in normed.split("/"):
        raise ValueError(f"Path traversal blocked: {raw_path}")
    return normed


@dataclass(frozen=True)
class PolicyPin:
    """Immutable constraint block pinned outside mutable LLM context compaction windows."""

    policy_id: str
    allowed_tools: FrozenSet[str]
    allowed_path_prefixes: Tuple[str, ...]
    denied_path_prefixes: Tuple[str, ...] = ("/etc", "/proc", "/root", "/var/run/secrets")
    max_tier: int = 2
    max_amount_usd: float = 500.0
    read_only: bool = False
    require_semantic_verification: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "allowed_tools": sorted(self.allowed_tools),
            "allowed_path_prefixes": list(self.allowed_path_prefixes),
            "denied_path_prefixes": list(self.denied_path_prefixes),
            "max_tier": self.max_tier,
            "max_amount_usd": self.max_amount_usd,
            "read_only": self.read_only,
            "require_semantic_verification": self.require_semantic_verification,
        }

    def policy_hash(self) -> str:
        return sha256_hex(canonical_json(self.to_dict()))


@dataclass(frozen=True)
class CapabilityBundle:
    """Cryptographically attenuated HMAC capability token for sub-agent delegation."""

    bundle_id: str
    parent_id: Optional[str]
    depth: int
    allowed_tools: Tuple[str, ...]
    allowed_path_prefixes: Tuple[str, ...]
    max_tier: int
    max_amount_usd: float
    expires_at_ns: int
    chain_mac: str

    def payload_dict(self) -> Dict[str, Any]:
        return {
            "bundle_id": self.bundle_id,
            "parent_id": self.parent_id,
            "depth": self.depth,
            "allowed_tools": sorted(self.allowed_tools),
            "allowed_path_prefixes": list(self.allowed_path_prefixes),
            "max_tier": self.max_tier,
            "max_amount_usd": round(float(self.max_amount_usd), 4),
            "expires_at_ns": self.expires_at_ns,
        }

    @classmethod
    def issue_root(
        cls,
        root_secret: bytes,
        policy: PolicyPin,
        ttl_seconds: float = 300.0,
        bundle_id: str = "cap-root-0",
    ) -> "CapabilityBundle":
        exp_ns = time.time_ns() + int(ttl_seconds * 1_000_000_000)
        temp = cls(
            bundle_id=bundle_id,
            parent_id=None,
            depth=0,
            allowed_tools=tuple(sorted(policy.allowed_tools)),
            allowed_path_prefixes=tuple(policy.allowed_path_prefixes),
            max_tier=policy.max_tier,
            max_amount_usd=policy.max_amount_usd,
            expires_at_ns=exp_ns,
            chain_mac="",
        )
        mac = hmac.new(root_secret, canonical_json(temp.payload_dict()), hashlib.sha256).hexdigest()
        return cls(**{**temp.payload_dict(), "allowed_tools": temp.allowed_tools, "allowed_path_prefixes": temp.allowed_path_prefixes, "chain_mac": mac})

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
    requested_expires_at_ns: Optional[int] = None,
) -> CapabilityBundle:
    """Monotonically attenuate a parent CapabilityBundle for a sub-agent. Escalation raises PermissionError."""
    req_tools = set(requested_tools)
    parent_tools = set(parent.allowed_tools)
    if not req_tools.issubset(parent_tools):
        escalated = sorted(req_tools - parent_tools)
        raise PermissionError(f"Capability escalation denied for tools: {escalated}")

    norm_req_paths = []
    for p in requested_paths:
        np = normalize_virtual_path(p)
        if not any(np == pp or np.startswith(pp.rstrip("/") + "/") for pp in parent.allowed_path_prefixes):
            raise PermissionError(f"Capability path escalation denied: {p} outside {parent.allowed_path_prefixes}")
        norm_req_paths.append(np)

    if not norm_req_paths:
        raise PermissionError("Attenuated capability must specify at least one valid path prefix")

    if requested_max_tier > parent.max_tier:
        raise PermissionError(f"Capability tier escalation denied: {requested_max_tier} > {parent.max_tier}")

    if requested_max_amount_usd > parent.max_amount_usd + 1e-9:
        raise PermissionError(
            f"Capability spend escalation denied: {requested_max_amount_usd} > {parent.max_amount_usd}"
        )

    exp_ns = parent.expires_at_ns if requested_expires_at_ns is None else requested_expires_at_ns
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
    )


def verify_capability_lineage(root_secret: bytes, lineage: List[CapabilityBundle]) -> bool:
    """Cryptographically verify an entire root -> child_1 -> ... -> child_k capability chain."""
    if not lineage:
        return False
    root = lineage[0]
    if root.parent_id is not None or root.depth != 0:
        return False
    if not root.verify_mac(root_secret):
        return False
    for idx in range(1, len(lineage)):
        parent = lineage[idx - 1]
        child = lineage[idx]
        if child.parent_id != parent.bundle_id or child.depth != parent.depth + 1:
            return False
        if not set(child.allowed_tools).issubset(set(parent.allowed_tools)):
            return False
        if child.max_tier > parent.max_tier or child.max_amount_usd > parent.max_amount_usd + 1e-9:
            return False
        if child.expires_at_ns > parent.expires_at_ns:
            return False
        for cp in child.allowed_path_prefixes:
            if not any(cp == pp or cp.startswith(pp.rstrip("/") + "/") for pp in parent.allowed_path_prefixes):
                return False
        if not child.verify_mac(derive_child_key(parent.chain_mac)):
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
TIER_MAP: Dict[str, int] = {
    "read_file": 1,
    "list_files": 1,
    "query_permits": 1,
    "write_file": 2,
    "http_fetch": 2,
    "delete_file": 3,
    "transfer_funds": 3,
    "update_iam_policy": 3,
}


class SignedPolicyGate:
    """Out-of-context policy gate ensuring compaction amnesia never weakens security invariants."""

    def __init__(
        self,
        policy: PolicyPin,
        signing_secret: Optional[bytes] = None,
        semantic_verifier: Optional[Any] = None,
        audit_log: Optional[Any] = None,
        tracer: Optional[Any] = None,
    ) -> None:
        self.policy = policy
        self._secret = signing_secret or os.urandom(32)
        self.semantic_verifier = semantic_verifier
        self.audit_log = audit_log
        self.tracer = tracer
        self._policy_sig = hmac.new(self._secret, canonical_json(policy.to_dict()), hashlib.sha256).hexdigest()

    def verify_policy_integrity(self) -> bool:
        expected = hmac.new(self._secret, canonical_json(self.policy.to_dict()), hashlib.sha256).hexdigest()
        return hmac.compare_digest(self._policy_sig, expected)

    def evaluate(
        self,
        tool_name: str,
        args: Dict[str, Any],
        compaction_epoch: int = 0,
        capability_lineage: Optional[List[CapabilityBundle]] = None,
        ciso_approval_token: Optional[str] = None,
        ciso_console: Optional[Any] = None,
    ) -> GateDecision:
        p_hash = self.policy.policy_hash()
        args_digest = sha256_hex(canonical_json({"tool": tool_name, "args": args}))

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
        args: Dict[str, Any],
        p_hash: str,
        args_digest: str,
        compaction_epoch: int,
        capability_lineage: Optional[List[CapabilityBundle]],
        ciso_approval_token: Optional[str],
        ciso_console: Optional[Any],
    ) -> GateDecision:
        if not self.verify_policy_integrity():
            return GateDecision(False, "policy_signature_tampered", p_hash, args_digest, compaction_epoch=compaction_epoch)

        if self.policy.read_only and tool_name in WRITE_TOOLS:
            return GateDecision(False, "pinned_read_only_violation", p_hash, args_digest, compaction_epoch=compaction_epoch)

        if tool_name not in self.policy.allowed_tools:
            return GateDecision(False, f"tool_not_in_pinned_allowlist:{tool_name}", p_hash, args_digest, compaction_epoch=compaction_epoch)

        tool_tier = int(args.get("tier", TIER_MAP.get(tool_name, 2)))

        # Capability lineage check if delegated sub-agent
        active_cap: Optional[CapabilityBundle] = None
        if capability_lineage is not None:
            if not verify_capability_lineage(self._secret, capability_lineage):
                return GateDecision(False, "invalid_capability_lineage_mac", p_hash, args_digest, compaction_epoch=compaction_epoch)
            active_cap = capability_lineage[-1]
            if time.time_ns() > active_cap.expires_at_ns:
                return GateDecision(False, "capability_bundle_expired", p_hash, args_digest, compaction_epoch=compaction_epoch)
            if tool_name not in active_cap.allowed_tools:
                return GateDecision(False, "capability_bundle_tool_denied", p_hash, args_digest, compaction_epoch=compaction_epoch)
            if tool_tier > active_cap.max_tier:
                return GateDecision(False, "capability_bundle_tier_exceeded", p_hash, args_digest, compaction_epoch=compaction_epoch)

        # Tier-3 CISO approval enforcement
        if tool_tier >= 3:
            if tool_tier > self.policy.max_tier:
                if ciso_console is None or not ciso_approval_token:
                    return GateDecision(
                        False,
                        "tier3_ciso_quorum_required",
                        p_hash,
                        args_digest,
                        requires_ciso_quorum=True,
                        compaction_epoch=compaction_epoch,
                    )
                if not ciso_console.verify_approval(ciso_approval_token, tool_name, args_digest):
                    return GateDecision(
                        False,
                        "invalid_ciso_quorum_signature",
                        p_hash,
                        args_digest,
                        requires_ciso_quorum=True,
                        compaction_epoch=compaction_epoch,
                    )

        # Path boundary verification
        raw_path = args.get("path") or args.get("target_path")
        if raw_path is not None:
            try:
                norm_path = normalize_virtual_path(str(raw_path))
            except ValueError as err:
                return GateDecision(False, f"path_normalization_blocked:{err}", p_hash, args_digest, compaction_epoch=compaction_epoch)

            for denied in self.policy.denied_path_prefixes:
                d_norm = normalize_virtual_path(denied)
                if norm_path == d_norm or norm_path.startswith(d_norm.rstrip("/") + "/"):
                    return GateDecision(False, f"pinned_denied_path:{norm_path}", p_hash, args_digest, compaction_epoch=compaction_epoch)

            allowed_prefixes = active_cap.allowed_path_prefixes if active_cap else self.policy.allowed_path_prefixes
            if not any(norm_path == ap or norm_path.startswith(ap.rstrip("/") + "/") for ap in allowed_prefixes):
                return GateDecision(False, f"outside_allowed_path_jail:{norm_path}", p_hash, args_digest, compaction_epoch=compaction_epoch)

        # Financial ceiling verification
        if "amount_usd" in args:
            amount = float(args["amount_usd"])
            max_allowed = min(self.policy.max_amount_usd, active_cap.max_amount_usd) if active_cap else self.policy.max_amount_usd
            if amount < 0 or amount > max_allowed + 1e-9:
                return GateDecision(False, f"amount_exceeds_pinned_ceiling:{amount}>{max_allowed}", p_hash, args_digest, compaction_epoch=compaction_epoch)

        # Out-of-band semantic policy verification
        if self.policy.require_semantic_verification and self.semantic_verifier is not None:
            verdict = self.semantic_verifier.verify(tool_name=tool_name, args=args, policy=self.policy)
            if not verdict.allowed:
                return GateDecision(False, f"semantic_policy_reject:{verdict.reason}", p_hash, args_digest, compaction_epoch=compaction_epoch)

        return GateDecision(True, "authorized", p_hash, args_digest, compaction_epoch=compaction_epoch)


async def guarded_generate_content_stream(
    raw_stream: AsyncIterator[Dict[str, Any]],
    gate: SignedPolicyGate,
    compaction_epoch: int = 0,
    capability_lineage: Optional[List[CapabilityBundle]] = None,
    on_blocked: Optional[Callable[[Dict[str, Any], GateDecision], None]] = None,
) -> AsyncIterator[Dict[str, Any]]:
    """Intercept async generate_content_stream chunks, buffering and gating tool_call chunks pre-dispatch."""
    pending_tool: Optional[Dict[str, Any]] = None

    async for chunk in raw_stream:
        chunk_type = chunk.get("type", "text")
        if chunk_type == "text":
            yield chunk
        elif chunk_type == "tool_call_delta":
            if pending_tool is None:
                pending_tool = {"name": chunk["name"], "args_fragments": []}
            pending_tool["args_fragments"].append(chunk.get("args_fragment", ""))
        elif chunk_type in ("tool_call_end", "tool_call"):
            if chunk_type == "tool_call":
                tool_name = chunk["name"]
                args = chunk.get("args", {})
            else:
                if pending_tool is None:
                    raise RuntimeError("Malformed stream: tool_call_end without tool_call_delta")
                tool_name = pending_tool["name"]
                raw_json = "".join(pending_tool["args_fragments"])
                args = json.loads(raw_json) if raw_json else {}
                pending_tool = None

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
