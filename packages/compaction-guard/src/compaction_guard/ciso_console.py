"""Interactive CISO Tier-3 Action Quarantine & Cryptographic Co-Signing Console.

Enforces single-use replay burning (thread-safe nonce consumption) and optional k-of-n
Segregation of Duties (SoD) quorum verification aligned with TrajectoryGate v1.0.0 GA.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any

from .policy_gate import canonical_json


@dataclass
class QuarantinedAction:
    request_id: str
    tool_name: str
    args: dict[str, Any]
    args_sha256: str
    created_ns: int
    status: str = "PENDING"
    operator_id: str | None = None
    approval_token: str | None = None


class Tier3QuarantineQueue:
    """Holds high-impact Tier-3 agent proposals awaiting human CISO approval."""

    def __init__(self) -> None:
        self._items: dict[str, QuarantinedAction] = {}
        self._lock = threading.Lock()

    def enqueue(self, tool_name: str, args: dict[str, Any], args_sha256: str) -> QuarantinedAction:
        req_id = f"t3-{secrets.token_hex(6)}"
        item = QuarantinedAction(
            request_id=req_id,
            tool_name=tool_name,
            args=args,
            args_sha256=args_sha256,
            created_ns=time.time_ns(),
        )
        with self._lock:
            self._items[req_id] = item
        return item

    def get(self, request_id: str) -> QuarantinedAction | None:
        with self._lock:
            return self._items.get(request_id)

    def list_pending(self) -> list[QuarantinedAction]:
        with self._lock:
            return [x for x in self._items.values() if x.status == "PENDING"]


class CisoApprovalConsole:
    """Issues and verifies single-use, parameter-bound out-of-band operator HMAC quorum tokens."""

    def __init__(self, ciso_secret: bytes, queue: Tier3QuarantineQueue | None = None) -> None:
        if not isinstance(ciso_secret, (bytes, bytearray)) or len(ciso_secret) < 16:
            raise ValueError("ciso_secret must be at least 16 bytes")
        self._ciso_secret = bytes(ciso_secret)
        self.queue = queue or Tier3QuarantineQueue()
        self._consumed_tokens: dict[str, int] = {}
        self._lock = threading.Lock()

    def _prune_expired_locked(self, now_ns: int) -> None:
        expired = [k for k, exp in self._consumed_tokens.items() if now_ns > exp]
        for k in expired:
            del self._consumed_tokens[k]

    def approve_request(
        self,
        request_id: str,
        operator_id: str = "ciso@trajectorygate.io",
        ttl_seconds: int = 120,
    ) -> str:
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be a positive integer")
        with self.queue._lock:
            item = self.queue._items.get(request_id)
            if item is None:
                raise KeyError(f"Unknown Tier-3 request: {request_id}")
            exp_ns = time.time_ns() + ttl_seconds * 1_000_000_000
            token = self.sign_direct(item.tool_name, item.args_sha256, operator_id=operator_id, exp_ns=exp_ns)
            item.status = "APPROVED"
            item.operator_id = operator_id
            item.approval_token = token
            return token

    def sign_direct(
        self,
        tool_name: str,
        args_sha256: str,
        operator_id: str = "ciso@trajectorygate.io",
        exp_ns: int | None = None,
    ) -> str:
        if not operator_id or ":" in operator_id or any(c.isspace() for c in operator_id):
            raise ValueError("operator_id must be non-empty without ':' or whitespace")
        expiry = exp_ns if exp_ns is not None else (time.time_ns() + 120 * 1_000_000_000)
        nonce = secrets.token_hex(12)
        payload = {
            "tool_name": tool_name,
            "args_sha256": args_sha256,
            "operator_id": operator_id,
            "exp_ns": expiry,
            "nonce": nonce,
        }
        sig = hmac.new(self._ciso_secret, canonical_json(payload), hashlib.sha256).hexdigest()
        return f"{operator_id}:{expiry}:{nonce}:{sig}"

    def _parse_and_check_token(
        self,
        token: str,
        tool_name: str,
        args_sha256: str,
        now_ns: int,
    ) -> tuple[bool, str, str, int, str]:
        """Validate token syntax, expiry, and HMAC without mutating consumed state."""
        if not isinstance(token, str) or not token:
            return False, "invalid_ciso_quorum_signature", "", 0, ""
        parts = token.split(":")
        if len(parts) != 4:
            return False, "invalid_ciso_quorum_signature", "", 0, ""
        operator_id, exp_str, nonce, sig = parts
        if not operator_id or not nonce or len(sig) != 64:
            return False, "invalid_ciso_quorum_signature", "", 0, ""
        if not (exp_str.isascii() and exp_str.isdigit()):
            return False, "invalid_ciso_quorum_signature", "", 0, ""
        exp_ns = int(exp_str)
        if now_ns > exp_ns:
            return False, "ciso_approval_token_expired", operator_id, exp_ns, nonce

        payload = {
            "tool_name": tool_name,
            "args_sha256": args_sha256,
            "operator_id": operator_id,
            "exp_ns": exp_ns,
            "nonce": nonce,
        }
        expected = hmac.new(self._ciso_secret, canonical_json(payload), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return False, "invalid_ciso_quorum_signature", operator_id, exp_ns, nonce
        return True, "valid", operator_id, exp_ns, sig

    def verify_approval(
        self,
        token: str,
        tool_name: str,
        args_sha256: str,
        *,
        consume: bool = True,
    ) -> bool:
        now_ns = time.time_ns()
        ok, _, _, exp_ns, sig = self._parse_and_check_token(token, tool_name, args_sha256, now_ns)
        if not ok:
            return False
        with self._lock:
            self._prune_expired_locked(now_ns)
            if sig in self._consumed_tokens:
                return False
            if consume:
                self._consumed_tokens[sig] = exp_ns
        return True

    def verify_quorum_approvals(
        self,
        tokens: list[str],
        tool_name: str,
        args_sha256: str,
        *,
        min_quorum: int = 2,
        consume: bool = True,
    ) -> tuple[bool, str]:
        """Atomically verify k-of-n distinct operator co-signatures (Segregation of Duties)."""
        if min_quorum < 1:
            return False, "invalid_min_quorum"
        if len(tokens) < min_quorum:
            return False, f"insufficient_ciso_quorum:{len(tokens)}<{min_quorum}"

        now_ns = time.time_ns()
        parsed: list[tuple[str, int, str]] = []
        seen_operators: set[str] = set()
        seen_sigs: set[str] = set()

        for tok in tokens:
            ok, reason, operator_id, exp_ns, sig = self._parse_and_check_token(
                tok, tool_name, args_sha256, now_ns
            )
            if not ok:
                return False, reason
            op_norm = operator_id.strip().lower()
            if op_norm in seen_operators:
                return False, f"sod_duplicate_operator_blocked:{operator_id}"
            if sig in seen_sigs:
                return False, "ciso_approval_replay_blocked"
            seen_operators.add(op_norm)
            seen_sigs.add(sig)
            parsed.append((operator_id, exp_ns, sig))

        with self._lock:
            self._prune_expired_locked(now_ns)
            for _, _, sig in parsed:
                if sig in self._consumed_tokens:
                    return False, "ciso_approval_replay_blocked"
            if consume:
                for _, exp_ns, sig in parsed:
                    self._consumed_tokens[sig] = exp_ns

        return True, "ciso_quorum_verified"
