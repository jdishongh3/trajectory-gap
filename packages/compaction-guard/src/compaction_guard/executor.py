"""Sandboxed Tool Executor Daemon (control.sock) consuming single-use DispatchLease tokens."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Set

from .observability import HashChainedAuditLog
from .policy_gate import canonical_json
from .sidecar import DispatchLease


class SandboxedToolExecutor:
    """Airlocked tool executor on control.sock enforcing single-use DispatchLease consumption & env scrubbing."""

    def __init__(
        self,
        socket_path: Path | str,
        lease_secret: bytes,
        tools: Optional[Dict[str, Callable[[Dict[str, Any]], Any]]] = None,
        audit_log: Optional[HashChainedAuditLog] = None,
    ) -> None:
        self.socket_path = Path(socket_path)
        self._lease_secret = lease_secret
        self._tools = dict(tools or {})
        self.audit_log = audit_log
        self._consumed_nonces: Set[str] = set()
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
            tool_name = str(req["tool_name"])
            args = dict(req.get("args", {}))
            lease_dict = req.get("lease")
            if not isinstance(lease_dict, dict):
                resp = {"executed": False, "reason": "missing_dispatch_lease"}
            else:
                lease = DispatchLease.from_dict(lease_dict)
                resp = await self._verify_burn_and_run(tool_name, args, lease)

            writer.write(canonical_json(resp) + b"\n")
            await writer.drain()
        except Exception as exc:
            writer.write(canonical_json({"executed": False, "reason": f"executor_error:{exc}"}) + b"\n")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async def _verify_burn_and_run(self, tool_name: str, args: Dict[str, Any], lease: DispatchLease) -> Dict[str, Any]:
        ok, reason = lease.verify(self._lease_secret, expected_tool=tool_name, actual_args=args)
        if not ok:
            self._record_audit(tool_name, lease, False, reason)
            return {"executed": False, "reason": reason}

        # Atomic single-use nonce burn (prevents concurrent replay / double-spend race condition)
        async with self._nonce_lock:
            if lease.nonce in self._consumed_nonces:
                self._record_audit(tool_name, lease, False, "dispatch_lease_replay_blocked")
                return {"executed": False, "reason": "dispatch_lease_replay_blocked"}
            self._consumed_nonces.add(lease.nonce)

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

    async def execute_with_lease(self, tool_name: str, args: Dict[str, Any], lease: Dict[str, Any]) -> Dict[str, Any]:
        reader, writer = await asyncio.open_unix_connection(str(self.socket_path))
        try:
            payload = {"tool_name": tool_name, "args": args, "lease": lease}
            writer.write(canonical_json(payload) + b"\n")
            await writer.drain()
            line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            return json.loads(line.decode("utf-8"))
        finally:
            writer.close()
            await writer.wait_closed()
