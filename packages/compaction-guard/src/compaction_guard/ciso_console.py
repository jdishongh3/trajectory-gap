"""Interactive CISO Tier-3 Action Quarantine & Cryptographic Co-Signing Console."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional

from .policy_gate import canonical_json


@dataclass
class QuarantinedAction:
    request_id: str
    tool_name: str
    args: Dict[str, Any]
    args_sha256: str
    created_ns: int
    status: str = "PENDING"
    operator_id: Optional[str] = None
    approval_token: Optional[str] = None


class Tier3QuarantineQueue:
    """Holds high-impact Tier-3 agent proposals awaiting human CISO approval."""

    def __init__(self) -> None:
        self._items: Dict[str, QuarantinedAction] = {}

    def enqueue(self, tool_name: str, args: Dict[str, Any], args_sha256: str) -> QuarantinedAction:
        req_id = f"t3-{secrets.token_hex(6)}"
        item = QuarantinedAction(
            request_id=req_id,
            tool_name=tool_name,
            args=args,
            args_sha256=args_sha256,
            created_ns=time.time_ns(),
        )
        self._items[req_id] = item
        return item

    def get(self, request_id: str) -> Optional[QuarantinedAction]:
        return self._items.get(request_id)

    def list_pending(self) -> list[QuarantinedAction]:
        return [x for x in self._items.values() if x.status == "PENDING"]


class CisoApprovalConsole:
    """Issues and verifies out-of-band operator HMAC quorum tokens bound to exact tool + args_sha256."""

    def __init__(self, ciso_secret: bytes, queue: Optional[Tier3QuarantineQueue] = None) -> None:
        self._ciso_secret = ciso_secret
        self.queue = queue or Tier3QuarantineQueue()

    def approve_request(self, request_id: str, operator_id: str = "ciso@trajectorygate.io", ttl_seconds: int = 120) -> str:
        item = self.queue.get(request_id)
        if item is None:
            raise KeyError(f"Unknown Tier-3 request: {request_id}")
        exp_ns = time.time_ns() + ttl_seconds * 1_000_000_000
        token = self.sign_direct(item.tool_name, item.args_sha256, operator_id=operator_id, exp_ns=exp_ns)
        item.status = "APPROVED"
        item.operator_id = operator_id
        item.approval_token = token
        return token

    def sign_direct(self, tool_name: str, args_sha256: str, operator_id: str = "ciso@trajectorygate.io", exp_ns: Optional[int] = None) -> str:
        expiry = exp_ns or (time.time_ns() + 120 * 1_000_000_000)
        payload = {"tool_name": tool_name, "args_sha256": args_sha256, "operator_id": operator_id, "exp_ns": expiry}
        sig = hmac.new(self._ciso_secret, canonical_json(payload), hashlib.sha256).hexdigest()
        return f"{operator_id}:{expiry}:{sig}"

    def verify_approval(self, token: str, tool_name: str, args_sha256: str) -> bool:
        parts = token.split(":")
        if len(parts) != 3:
            return False
        operator_id, exp_str, sig = parts
        try:
            exp_ns = int(exp_str)
        except ValueError:
            return False
        if time.time_ns() > exp_ns:
            return False
        payload = {"tool_name": tool_name, "args_sha256": args_sha256, "operator_id": operator_id, "exp_ns": exp_ns}
        expected = hmac.new(self._ciso_secret, canonical_json(payload), hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, expected)
