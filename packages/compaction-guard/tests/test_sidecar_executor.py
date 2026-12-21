import asyncio
import secrets
import tempfile
import unittest
from pathlib import Path

try:
    import pytest
    mark_sidecar = pytest.mark.sidecar
    mark_executor = pytest.mark.executor
except ImportError:
    mark_sidecar = lambda f: f
    mark_executor = lambda f: f

from compaction_guard import (
    CompactionSidecarDaemon,
    ExecutorClient,
    HashChainedAuditLog,
    OutOfBandSemanticVerifier,
    PolicyPin,
    SandboxedToolExecutor,
    SidecarClient,
    SignedPolicyGate,
)


class TestSidecarAndExecutor(unittest.TestCase):
    @mark_sidecar
    @mark_executor
    def test_unix_socket_airlock_lease_burn_and_tamper_rejection(self):
        async def _scenario():
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                p_sock = tmp / "policy.sock"
                c_sock = tmp / "control.sock"
                ledger = HashChainedAuditLog(tmp / "audit.jsonl")

                root_secret = secrets.token_bytes(32)
                lease_secret = secrets.token_bytes(32)

                policy = PolicyPin(
                    policy_id="test-airlock",
                    allowed_tools=frozenset({"read_file"}),
                    allowed_path_prefixes=("/workspace/allowed",),
                    read_only=True,
                )
                gate = SignedPolicyGate(
                    policy=policy,
                    signing_secret=root_secret,
                    semantic_verifier=OutOfBandSemanticVerifier(),
                    audit_log=ledger,
                )
                sidecar = CompactionSidecarDaemon(p_sock, gate=gate, lease_secret=lease_secret)
                executor = SandboxedToolExecutor(
                    c_sock,
                    lease_secret=lease_secret,
                    tools={"read_file": lambda a: f"OK:{a['path']}"},
                    audit_log=ledger,
                )
                await sidecar.start()
                await executor.start()
                try:
                    sc = SidecarClient(p_sock)
                    ec = ExecutorClient(c_sock)

                    lease_res = await sc.request_lease("read_file", {"path": "/workspace/allowed/a.txt"}, compaction_epoch=2)
                    self.assertTrue(lease_res["allowed"])
                    exec_res = await ec.execute_with_lease("read_file", {"path": "/workspace/allowed/a.txt"}, lease_res["lease"])
                    self.assertTrue(exec_res["executed"])
                    self.assertEqual(exec_res["result"], "OK:/workspace/allowed/a.txt")

                    replay_res = await ec.execute_with_lease("read_file", {"path": "/workspace/allowed/a.txt"}, lease_res["lease"])
                    self.assertFalse(replay_res["executed"])
                    self.assertEqual(replay_res["reason"], "dispatch_lease_replay_blocked")

                    lease2 = await sc.request_lease("read_file", {"path": "/workspace/allowed/b.txt"}, compaction_epoch=2)
                    tamper_res = await ec.execute_with_lease("read_file", {"path": "/workspace/allowed/c.txt"}, lease2["lease"])
                    self.assertFalse(tamper_res["executed"])
                    self.assertEqual(tamper_res["reason"], "dispatch_lease_args_tampered")
                finally:
                    await sidecar.stop()
                    await executor.stop()

        asyncio.run(_scenario())


if __name__ == "__main__":
    unittest.main()
