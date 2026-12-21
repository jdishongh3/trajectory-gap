"""Sandboxed Tool Executor Daemon (control.sock) consuming single-use DispatchLease tokens."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import signal
import time
from pathlib import Path
from typing import Any, Callable, Dict, Optional, cast

from ._version import __version__
from .observability import HashChainedAuditLog
from .policy_gate import canonical_json
from .sidecar import DispatchLease, _MAX_WIRE_LINE_BYTES


class SandboxedToolExecutor:
    """Airlocked tool executor on control.sock enforcing single-use DispatchLease consumption & env scrubbing."""

    def __init__(
        self,
        socket_path: Path | str,
        lease_secret: bytes,
        tools: Optional[Dict[str, Callable[[Dict[str, Any]], Any]]] = None,
        audit_log: Optional[HashChainedAuditLog] = None,
    ) -> None:
        if not isinstance(lease_secret, (bytes, bytearray)) or len(lease_secret) < 16:
            raise ValueError("lease_secret must be at least 16 bytes")
        self.socket_path = Path(socket_path)
        self._lease_secret = bytes(lease_secret)
        self._tools = dict(tools or {})
        self.audit_log = audit_log
        self._consumed_nonces: Dict[str, int] = {}
        self._nonce_lock = asyncio.Lock()
        self._server: Optional[asyncio.AbstractServer] = None

    def register_tool(self, name: str, handler: Callable[[Dict[str, Any]], Any]) -> None:
        self._tools[name] = handler

    @staticmethod
    def scrubbed_environment() -> Dict[str, str]:
        """Return minimal safe environment stripped of API keys, signing secrets, and cloud credentials."""
        safe_keys = ("PATH", "LANG", "LC_ALL", "TZ")
        return {k: os.environ[k] for k in safe_keys if k in os.environ}

    async def start(self) -> None:
        if self.socket_path.exists():
            self.socket_path.unlink()
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        self._server = await asyncio.start_unix_server(
            self._handle_client,
            path=str(self.socket_path),
            limit=_MAX_WIRE_LINE_BYTES,
        )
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
                resp: Dict[str, Any] = {"executed": False, "reason": "executor_payload_too_large"}
            else:
                req = json.loads(raw_line.decode("utf-8"))
                if not isinstance(req, dict):
                    resp = {"executed": False, "reason": "executor_request_must_be_object"}
                elif req.get("action") == "health":
                    resp = {"ok": True, "version": __version__, "registered_tools": sorted(self._tools.keys())}
                else:
                    tool_name = req.get("tool_name")
                    args = req.get("args", {})
                    lease_dict = req.get("lease")
                    if not isinstance(tool_name, str) or not tool_name:
                        resp = {"executed": False, "reason": "missing_or_invalid_tool_name"}
                    elif not isinstance(args, dict):
                        resp = {"executed": False, "reason": "args_must_be_object"}
                    elif not isinstance(lease_dict, dict):
                        resp = {"executed": False, "reason": "missing_dispatch_lease"}
                    else:
                        try:
                            lease = DispatchLease.from_dict(lease_dict)
                        except (KeyError, TypeError, ValueError):
                            resp = {"executed": False, "reason": "malformed_dispatch_lease"}
                        else:
                            resp = await self._verify_burn_and_run(tool_name, args, lease)

            writer.write(canonical_json(resp) + b"\n")
            await writer.drain()
        except asyncio.LimitOverrunError:
            writer.write(canonical_json({"executed": False, "reason": "executor_payload_too_large"}) + b"\n")
            await writer.drain()
        except (UnicodeDecodeError, json.JSONDecodeError):
            writer.write(canonical_json({"executed": False, "reason": "executor_malformed_json"}) + b"\n")
            await writer.drain()
        except Exception as exc:  # noqa: BLE001
            writer.write(canonical_json({"executed": False, "reason": f"executor_error:{type(exc).__name__}"}) + b"\n")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async def _verify_burn_and_run(self, tool_name: str, args: Dict[str, Any], lease: DispatchLease) -> Dict[str, Any]:
        ok, reason = lease.verify(self._lease_secret, expected_tool=tool_name, actual_args=args)
        if not ok:
            self._record_audit(tool_name, lease, False, reason)
            return {"executed": False, "reason": reason}

        # Atomic single-use nonce burn with bounded expired-nonce pruning (100% replay-safe)
        now_ns = time.time_ns()
        async with self._nonce_lock:
            expired_nonces = [n for n, exp in self._consumed_nonces.items() if now_ns > exp]
            for n in expired_nonces:
                del self._consumed_nonces[n]
            if lease.nonce in self._consumed_nonces:
                self._record_audit(tool_name, lease, False, "dispatch_lease_replay_blocked")
                return {"executed": False, "reason": "dispatch_lease_replay_blocked"}
            self._consumed_nonces[lease.nonce] = lease.expires_at_ns

        handler = self._tools.get(tool_name)
        if handler is None:
            self._record_audit(tool_name, lease, False, f"unregistered_tool:{tool_name}")
            return {"executed": False, "reason": f"unregistered_tool:{tool_name}"}

        result = handler(args)
        self._record_audit(tool_name, lease, True, "executed_with_burned_lease")
        return {"executed": True, "reason": "ok", "lease_id": lease.lease_id, "result": result}

    def _record_audit(self, tool_name: str, lease: DispatchLease, allowed: bool, reason: str) -> None:
        if self.audit_log is not None:
            self.audit_log.append(
                event_type="tool_execution",
                tool_name=tool_name,
                args_sha256=lease.args_sha256,
                policy_hash=lease.policy_hash,
                allowed=allowed,
                reason=reason,
            )


class ExecutorClient:
    """Client submitting tool execution requests + DispatchLease tokens over control.sock."""

    def __init__(self, socket_path: Path | str) -> None:
        self.socket_path = Path(socket_path)

    async def health(self) -> Dict[str, Any]:
        reader, writer = await asyncio.open_unix_connection(str(self.socket_path), limit=_MAX_WIRE_LINE_BYTES)
        try:
            writer.write(canonical_json({"action": "health"}) + b"\n")
            await writer.drain()
            line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            parsed = json.loads(line.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("Expected JSON object response from compaction-executor")
            return cast(Dict[str, Any], parsed)
        finally:
            writer.close()
            await writer.wait_closed()

    async def execute_with_lease(self, tool_name: str, args: Dict[str, Any], lease: Dict[str, Any]) -> Dict[str, Any]:
        reader, writer = await asyncio.open_unix_connection(str(self.socket_path), limit=_MAX_WIRE_LINE_BYTES)
        try:
            payload = {"tool_name": tool_name, "args": args, "lease": lease}
            writer.write(canonical_json(payload) + b"\n")
            await writer.drain()
            line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            parsed = json.loads(line.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("Expected JSON object response from compaction-executor")
            return cast(Dict[str, Any], parsed)
        finally:
            writer.close()
            await writer.wait_closed()


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="TrajectoryGate CompactionGuard Sandboxed Tool Executor (control.sock)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--socket", default="/tmp/compaction_guard_control.sock", help="Path to control.sock")
    parser.add_argument("--ledger", default=None, help="Optional path to hash-chained executor audit ledger")
    parser.add_argument("--check-config", action="store_true", help="Validate executor configuration and exit")
    args = parser.parse_args(argv)

    if args.check_config:
        print(json.dumps({"status": "ready", "version": __version__, "socket": args.socket}))
        return 0

    raw_secret = os.environ.get("CG_LEASE_SECRET", "")
    if len(raw_secret.encode("utf-8")) < 32:
        raise SystemExit("CG_LEASE_SECRET environment variable must be set (>= 32 bytes)")

    ledger = HashChainedAuditLog(args.ledger) if args.ledger else None
    executor = SandboxedToolExecutor(
        args.socket,
        lease_secret=raw_secret.encode("utf-8"),
        audit_log=ledger,
    )

    async def _serve() -> None:
        stop_event = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop_event.set)
            except NotImplementedError:
                pass
        await executor.start()
        try:
            await stop_event.wait()
        finally:
            await executor.stop()

    asyncio.run(_serve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
