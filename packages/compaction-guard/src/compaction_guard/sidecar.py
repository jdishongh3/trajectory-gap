"""Isolated Unix-Domain-Socket Policy Sidecar Daemon (policy.sock) issuing DispatchLease tokens."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import hmac
import json
import logging
import os
import secrets
import signal
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from ._version import __version__
from .observability import HashChainedAuditLog, TelemetryTracer
from .policy_gate import (
    CapabilityBundle,
    PolicyPin,
    SignedPolicyGate,
    canonical_json,
    parse_strict_json,
    sha256_hex,
)
from .semantic import OutOfBandSemanticVerifier

_MAX_WIRE_LINE_BYTES = 65536
_LOGGER = logging.getLogger(__name__)


async def _write_json_line_safe(writer: asyncio.StreamWriter, payload: dict[str, Any]) -> None:
    try:
        writer.write(canonical_json(payload) + b"\n")
        await writer.drain()
    except OSError as exc:
        _LOGGER.debug("Sidecar client disconnected before response flush: %s", exc)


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

    def payload_dict(self) -> dict[str, Any]:
        return {
            "lease_id": self.lease_id,
            "tool_name": self.tool_name,
            "args_sha256": self.args_sha256,
            "policy_hash": self.policy_hash,
            "nonce": self.nonce,
            "expires_at_ns": self.expires_at_ns,
        }

    def to_dict(self) -> dict[str, Any]:
        d = self.payload_dict()
        d["signature"] = self.signature
        return d

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DispatchLease:
        exp_ns = data["expires_at_ns"]
        if isinstance(exp_ns, bool) or not isinstance(exp_ns, int):
            raise TypeError("expires_at_ns must be an integer")
        for field_name in ("lease_id", "tool_name", "args_sha256", "policy_hash", "nonce", "signature"):
            if not isinstance(data[field_name], str) or not data[field_name]:
                raise TypeError(f"{field_name} must be a non-empty string")
        return cls(
            lease_id=data["lease_id"],
            tool_name=data["tool_name"],
            args_sha256=data["args_sha256"],
            policy_hash=data["policy_hash"],
            nonce=data["nonce"],
            expires_at_ns=exp_ns,
            signature=data["signature"],
        )

    @classmethod
    def mint(
        cls,
        lease_secret: bytes,
        tool_name: str,
        args_sha256: str,
        policy_hash: str,
        ttl_seconds: float = 15.0,
    ) -> DispatchLease:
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
        return cls(
            lease_id=lease_id,
            tool_name=tool_name,
            args_sha256=args_sha256,
            policy_hash=policy_hash,
            nonce=nonce,
            expires_at_ns=exp_ns,
            signature=sig,
        )

    def verify(self, lease_secret: bytes, expected_tool: str, actual_args: dict[str, Any]) -> tuple[bool, str]:
        if time.time_ns() > self.expires_at_ns:
            return False, "dispatch_lease_expired"
        if self.tool_name != expected_tool:
            return False, "dispatch_lease_tool_mismatch"
        try:
            actual_digest = sha256_hex(canonical_json({"tool": expected_tool, "args": actual_args}))
        except (TypeError, ValueError):
            return False, "dispatch_lease_non_canonical_args"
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
        ciso_console: Any | None = None,
    ) -> None:
        if not isinstance(lease_secret, (bytes, bytearray)) or len(lease_secret) < 16:
            raise ValueError("lease_secret must be at least 16 bytes")
        self.socket_path = Path(socket_path)
        self.gate = gate
        self._lease_secret = bytes(lease_secret)
        self.lease_ttl_seconds = lease_ttl_seconds
        self.ciso_console = ciso_console
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        if self.socket_path.is_symlink() or self.socket_path.exists():
            self.socket_path.unlink()
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        old_umask = os.umask(0o177)
        try:
            self._server = await asyncio.start_unix_server(
                self._handle_client,
                path=str(self.socket_path),
                limit=_MAX_WIRE_LINE_BYTES,
            )
        finally:
            os.umask(old_umask)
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
            if len(raw_line) > _MAX_WIRE_LINE_BYTES:
                resp: dict[str, Any] = {"allowed": False, "reason": "sidecar_payload_too_large"}
            else:
                req = parse_strict_json(raw_line.decode("utf-8"))
                if not isinstance(req, dict):
                    resp = {"allowed": False, "reason": "sidecar_request_must_be_object"}
                else:
                    resp = self._dispatch_request(req)

            await _write_json_line_safe(writer, resp)
        except asyncio.LimitOverrunError:
            await _write_json_line_safe(writer, {"allowed": False, "reason": "sidecar_payload_too_large"})
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            await _write_json_line_safe(writer, {"allowed": False, "reason": "sidecar_malformed_json"})
        except Exception as exc:  # noqa: BLE001
            await _write_json_line_safe(
                writer, {"allowed": False, "reason": f"sidecar_error:{type(exc).__name__}"}
            )
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError as exc:
                _LOGGER.debug("Sidecar socket close error: %s", exc)

    def _dispatch_request(self, req: dict[str, Any]) -> dict[str, Any]:
        action = req.get("action", "authorize")
        if action == "health":
            return {"ok": True, "version": __version__, "policy_hash": self.gate.policy.policy_hash()}
        if action != "authorize":
            return {"allowed": False, "reason": f"unknown_sidecar_action:{action}"}

        tool_name = req.get("tool_name")
        if not isinstance(tool_name, str) or not tool_name:
            return {"allowed": False, "reason": "missing_or_invalid_tool_name"}
        raw_args = req.get("args", {})
        if not isinstance(raw_args, dict):
            return {"allowed": False, "reason": "args_must_be_object"}

        raw_epoch = req.get("compaction_epoch", 0)
        if isinstance(raw_epoch, bool) or not isinstance(raw_epoch, int) or raw_epoch < 0:
            return {"allowed": False, "reason": "invalid_compaction_epoch"}

        lineage: list[CapabilityBundle] | None = None
        if "capability_lineage" in req and req["capability_lineage"] is not None:
            raw_lineage = req["capability_lineage"]
            if not isinstance(raw_lineage, list):
                return {"allowed": False, "reason": "invalid_capability_lineage_payload"}
            try:
                lineage = [CapabilityBundle.from_dict(item) for item in raw_lineage]
            except (KeyError, TypeError, ValueError):
                return {"allowed": False, "reason": "invalid_capability_lineage_payload"}

        ciso_token = req.get("ciso_approval_token")
        if ciso_token is not None and not isinstance(ciso_token, str):
            return {"allowed": False, "reason": "invalid_ciso_approval_token"}
        ciso_tokens = req.get("ciso_approval_tokens")
        if ciso_tokens is not None and (
            not isinstance(ciso_tokens, list) or not all(isinstance(t, str) for t in ciso_tokens)
        ):
            return {"allowed": False, "reason": "invalid_ciso_approval_tokens"}

        decision = self.gate.evaluate(
            tool_name=tool_name,
            args=raw_args,
            compaction_epoch=raw_epoch,
            capability_lineage=lineage,
            ciso_approval_token=ciso_token,
            ciso_console=self.ciso_console,
            ciso_approval_tokens=ciso_tokens,
        )
        if decision.allowed:
            lease = DispatchLease.mint(
                lease_secret=self._lease_secret,
                tool_name=tool_name,
                args_sha256=decision.args_sha256,
                policy_hash=decision.policy_hash,
                ttl_seconds=self.lease_ttl_seconds,
            )
            return {"allowed": True, "reason": decision.reason, "lease": lease.to_dict()}
        return {
            "allowed": False,
            "reason": decision.reason,
            "policy_hash": decision.policy_hash,
            "requires_ciso_quorum": decision.requires_ciso_quorum,
        }


class SidecarClient:
    """Untrusted worker client talking strictly to policy.sock without secret access."""

    def __init__(self, socket_path: Path | str) -> None:
        self.socket_path = Path(socket_path)

    async def health(self) -> dict[str, Any]:
        reader, writer = await asyncio.open_unix_connection(str(self.socket_path), limit=_MAX_WIRE_LINE_BYTES)
        try:
            writer.write(canonical_json({"action": "health"}) + b"\n")
            await writer.drain()
            line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            parsed = json.loads(line.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise TypeError("Expected JSON object response from compaction-sidecar")
            return cast(dict[str, Any], parsed)
        finally:
            writer.close()
            await writer.wait_closed()

    async def request_lease(
        self,
        tool_name: str,
        args: dict[str, Any],
        compaction_epoch: int = 0,
        *,
        capability_lineage: list[CapabilityBundle] | None = None,
        ciso_approval_token: str | None = None,
        ciso_approval_tokens: list[str] | None = None,
    ) -> dict[str, Any]:
        reader, writer = await asyncio.open_unix_connection(str(self.socket_path), limit=_MAX_WIRE_LINE_BYTES)
        try:
            payload: dict[str, Any] = {
                "action": "authorize",
                "tool_name": tool_name,
                "args": args,
                "compaction_epoch": compaction_epoch,
            }
            if capability_lineage is not None:
                payload["capability_lineage"] = [cap.to_dict() for cap in capability_lineage]
            if ciso_approval_token is not None:
                payload["ciso_approval_token"] = ciso_approval_token
            if ciso_approval_tokens is not None:
                payload["ciso_approval_tokens"] = list(ciso_approval_tokens)
            writer.write(canonical_json(payload) + b"\n")
            await writer.drain()
            line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            parsed = json.loads(line.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise TypeError("Expected JSON object response from compaction-sidecar")
            return cast(dict[str, Any], parsed)
        finally:
            writer.close()
            await writer.wait_closed()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TrajectoryGate CompactionGuard Unix-Socket Policy Sidecar")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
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
    if args.check_config:
        print(
            json.dumps({
                "status": "ready",
                "version": __version__,
                "policy_hash": policy.policy_hash(),
                "socket": args.socket,
            })
        )
        return 0

    raw_secret = os.environ.get("CG_LEASE_SECRET", "")
    if raw_secret:
        lease_secret = raw_secret.encode("utf-8")
        if len(lease_secret) < 32:
            raise SystemExit("CG_LEASE_SECRET must be at least 32 bytes when configured")
    else:
        lease_secret = secrets.token_bytes(32)

    ledger = HashChainedAuditLog(args.ledger)
    gate = SignedPolicyGate(
        policy=policy,
        semantic_verifier=OutOfBandSemanticVerifier(),
        audit_log=ledger,
        tracer=TelemetryTracer(),
    )
    daemon = CompactionSidecarDaemon(args.socket, gate=gate, lease_secret=lease_secret)

    async def _serve() -> None:
        stop_event = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop_event.set)
            except NotImplementedError:
                pass
        await daemon.start()
        try:
            await stop_event.wait()
        finally:
            await daemon.stop()

    asyncio.run(_serve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
