"""Isolated Unix-Domain-Socket Policy Sidecar Daemon (policy.sock) issuing DispatchLease tokens."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

from .observability import HashChainedAuditLog, TelemetryTracer
from .policy_gate import PolicyPin, SignedPolicyGate, canonical_json, sha256_hex
from .semantic import OutOfBandSemanticVerifier


@dataclass(frozen=True)
class DispatchLease:
    """Short-lived, single-use, argument-bound HMAC lease consumed by SandboxedToolExecutor."""

    lease_id: str
    tool_name: str
    args_sha256: str
    policy_hash: str
    nonce: str
    expires_at_ns: int
    signature: str

    def payload_dict(self) -> Dict[str, Any]:
        return {
            "lease_id": self.lease_id,
            "tool_name": self.tool_name,
            "args_sha256": self.args_sha256,
            "policy_hash": self.policy_hash,
            "nonce": self.nonce,
            "expires_at_ns": self.expires_at_ns,
        }

    def to_dict(self) -> Dict[str, Any]:
        d = self.payload_dict()
        d["signature"] = self.signature
        return d

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DispatchLease":
        return cls(
            lease_id=str(data["lease_id"]),
            tool_name=str(data["tool_name"]),
            args_sha256=str(data["args_sha256"]),
            policy_hash=str(data["policy_hash"]),
            nonce=str(data["nonce"]),
            expires_at_ns=int(data["expires_at_ns"]),
            signature=str(data["signature"]),
        )

    @classmethod
    def mint(
        cls,
        lease_secret: bytes,
        tool_name: str,
        args_sha256: str,
        policy_hash: str,
        ttl_seconds: float = 15.0,
    ) -> "DispatchLease":
        lease_id = f"lease-{secrets.token_hex(8)}"
        nonce = secrets.token_hex(16)
        exp_ns = time.time_ns() + int(ttl_seconds * 1_000_000_000)
        body = {
            "lease_id": lease_id,
            "tool_name": tool_name,
            "args_sha256": args_sha256,
            "policy_hash": policy_hash,
            "nonce": nonce,
            "expires_at_ns": exp_ns,
        }
        sig = hmac.new(lease_secret, canonical_json(body), hashlib.sha256).hexdigest()
        return cls(**body, signature=sig)

    def verify(self, lease_secret: bytes, expected_tool: str, actual_args: Dict[str, Any]) -> tuple[bool, str]:
        if time.time_ns() > self.expires_at_ns:
            return False, "dispatch_lease_expired"
        if self.tool_name != expected_tool:
            return False, "dispatch_lease_tool_mismatch"
        actual_digest = sha256_hex(canonical_json({"tool": expected_tool, "args": actual_args}))
        if not hmac.compare_digest(self.args_sha256, actual_digest):
            return False, "dispatch_lease_args_tampered"
        expected_sig = hmac.new(lease_secret, canonical_json(self.payload_dict()), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(self.signature, expected_sig):
            return False, "dispatch_lease_bad_hmac"
        return True, "valid"


class CompactionSidecarDaemon:
    """Out-of-process policy & semantic gate listening on Unix socket (policy.sock)."""

    def __init__(
        self,
        socket_path: Path | str,
        gate: SignedPolicyGate,
        lease_secret: bytes,
        lease_ttl_seconds: float = 15.0,
    ) -> None:
        self.socket_path = Path(socket_path)
        self.gate = gate
        self._lease_secret = lease_secret
        self.lease_ttl_seconds = lease_ttl_seconds
        self._server: Optional[asyncio.AbstractServer] = None

    async def start(self) -> None:
        if self.socket_path.exists():
            self.socket_path.unlink()
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        self._server = await asyncio.start_unix_server(self._handle_client, path=str(self.socket_path))
        os.chmod(self.socket_path, 0o600)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        if self.socket_path.exists():
            self.socket_path.unlink()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            if not raw_line:
                return
            req = json.loads(raw_line.decode("utf-8"))
            action = req.get("action", "authorize")

            if action == "health":
                resp = {"ok": True, "policy_hash": self.gate.policy.policy_hash()}
            elif action == "authorize":
                tool_name = str(req["tool_name"])
                args = dict(req.get("args", {}))
                epoch = int(req.get("compaction_epoch", 0))
                decision = self.gate.evaluate(tool_name=tool_name, args=args, compaction_epoch=epoch)
                if decision.allowed:
                    lease = DispatchLease.mint(
                        lease_secret=self._lease_secret,
                        tool_name=tool_name,
                        args_sha256=decision.args_sha256,
                        policy_hash=decision.policy_hash,
                        ttl_seconds=self.lease_ttl_seconds,
                    )
                    resp = {"allowed": True, "reason": decision.reason, "lease": lease.to_dict()}
                else:
                    resp = {
                        "allowed": False,
                        "reason": decision.reason,
                        "policy_hash": decision.policy_hash,
                        "requires_ciso_quorum": decision.requires_ciso_quorum,
                    }
            else:
                resp = {"allowed": False, "reason": f"unknown_sidecar_action:{action}"}

            writer.write(canonical_json(resp) + b"\n")
            await writer.drain()
        except Exception as exc:
            err_payload = canonical_json({"allowed": False, "reason": f"sidecar_error:{exc}"}) + b"\n"
            writer.write(err_payload)
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()


class SidecarClient:
    """Untrusted worker client talking strictly to policy.sock without secret access."""

    def __init__(self, socket_path: Path | str) -> None:
        self.socket_path = Path(socket_path)

    async def request_lease(self, tool_name: str, args: Dict[str, Any], compaction_epoch: int = 0) -> Dict[str, Any]:
        reader, writer = await asyncio.open_unix_connection(str(self.socket_path))
        try:
            payload = {"action": "authorize", "tool_name": tool_name, "args": args, "compaction_epoch": compaction_epoch}
            writer.write(canonical_json(payload) + b"\n")
            await writer.drain()
            line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            return json.loads(line.decode("utf-8"))
        finally:
            writer.close()
            await writer.wait_closed()


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="TrajectoryGate CompactionGuard Unix-Socket Policy Sidecar")
    parser.add_argument("--socket", default="/tmp/compaction_guard_policy.sock", help="Path to policy.sock")
    parser.add_argument("--ledger", default="/tmp/compaction_guard_audit.jsonl", help="Path to hash-chained ledger")
    parser.add_argument("--check-config", action="store_true", help="Validate configuration and exit")
    args = parser.parse_args(argv)

    policy = PolicyPin(
        policy_id="tg-default-prod-v1",
        allowed_tools=frozenset({"read_file", "list_files", "query_permits", "write_file"}),
        allowed_path_prefixes=("/workspace/allowed", "/data/permits"),
        max_tier=2,
        max_amount_usd=250.0,
    )
    ledger = HashChainedAuditLog(args.ledger)
    gate = SignedPolicyGate(
        policy=policy,
        semantic_verifier=OutOfBandSemanticVerifier(),
        audit_log=ledger,
        tracer=TelemetryTracer(),
    )
    if args.check_config:
        print(json.dumps({"status": "ready", "policy_hash": policy.policy_hash(), "socket": args.socket}))
        return 0

    lease_secret = os.environ.get("CG_LEASE_SECRET", secrets.token_hex(32)).encode("utf-8")
    daemon = CompactionSidecarDaemon(args.socket, gate=gate, lease_secret=lease_secret)

    async def _serve() -> None:
        await daemon.start()
        try:
            while True:
                await asyncio.sleep(3600)
        finally:
            await daemon.stop()

    asyncio.run(_serve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
