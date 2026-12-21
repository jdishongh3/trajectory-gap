import asyncio
import concurrent.futures
import secrets
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

from compaction_guard import (
    CapabilityBundle,
    CisoApprovalConsole,
    CompactionSidecarDaemon,
    ExecutorClient,
    HashChainedAuditLog,
    OutOfBandSemanticVerifier,
    PolicyPin,
    SandboxedToolExecutor,
    SidecarClient,
    SignedPolicyGate,
    attenuate_capability,
    canonical_json,
)
from compaction_guard.policy_gate import sha256_hex


def _noop_mark(fn: Any) -> Any:
    return fn


try:
    import pytest

    mark_sidecar = pytest.mark.sidecar
    mark_executor = pytest.mark.executor
except ImportError:
    mark_sidecar = _noop_mark
    mark_executor = _noop_mark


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

                    self.assertTrue((await sc.health())["ok"])
                    self.assertTrue((await ec.health())["ok"])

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

    @mark_sidecar
    @mark_executor
    def test_wire_capability_lineage_and_2of2_ciso_quorum_over_policy_sock(self):
        async def _scenario():
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                p_sock = tmp / "policy.sock"
                root_secret = secrets.token_bytes(32)
                lease_secret = secrets.token_bytes(32)
                ciso_secret = secrets.token_bytes(32)

                policy = PolicyPin(
                    policy_id="wire-quorum-cap",
                    allowed_tools=frozenset({"read_file", "transfer_funds"}),
                    allowed_path_prefixes=("/workspace/allowed",),
                    max_tier=2,
                    max_amount_usd=1000.0,
                    read_only=False,
                    required_ciso_quorum=2,
                )
                ciso_console = CisoApprovalConsole(ciso_secret)
                gate = SignedPolicyGate(policy=policy, signing_secret=root_secret)
                sidecar = CompactionSidecarDaemon(
                    p_sock, gate=gate, lease_secret=lease_secret, ciso_console=ciso_console
                )
                await sidecar.start()
                try:
                    sc = SidecarClient(p_sock)

                    # 1. Attenuated sub-agent capability enforced over policy.sock
                    root_cap = CapabilityBundle.issue_root(root_secret, policy)
                    child_cap = attenuate_capability(
                        root_cap,
                        child_id="sub-ro",
                        requested_tools=["read_file"],
                        requested_paths=["/workspace/allowed/reports"],
                        requested_max_tier=1,
                        requested_max_amount_usd=0.0,
                    )
                    allowed_sub = await sc.request_lease(
                        "read_file",
                        {"path": "/workspace/allowed/reports/q1.txt"},
                        capability_lineage=[root_cap, child_cap],
                    )
                    self.assertTrue(allowed_sub["allowed"])
                    blocked_sub = await sc.request_lease(
                        "read_file",
                        {"path": "/workspace/allowed/other/secret.txt"},
                        capability_lineage=[root_cap, child_cap],
                    )
                    self.assertFalse(blocked_sub["allowed"])

                    # 2. Tier-3 2-of-2 SoD Quorum over policy.sock + single-use replay rejection
                    wire_args = {"amount_usd": 400.0}
                    digest = sha256_hex(canonical_json({"tool": "transfer_funds", "args": wire_args}))
                    tok_a1 = ciso_console.sign_direct("transfer_funds", digest, operator_id="ciso@tg.io")
                    tok_a2 = ciso_console.sign_direct("transfer_funds", digest, operator_id="ciso@tg.io")
                    tok_b = ciso_console.sign_direct("transfer_funds", digest, operator_id="controller@tg.io")

                    sod_res = await sc.request_lease(
                        "transfer_funds", wire_args, ciso_approval_tokens=[tok_a1, tok_a2]
                    )
                    self.assertFalse(sod_res["allowed"])
                    self.assertIn("sod_duplicate_operator_blocked", sod_res["reason"])

                    ok_res = await sc.request_lease(
                        "transfer_funds", wire_args, ciso_approval_tokens=[tok_a1, tok_b]
                    )
                    self.assertTrue(ok_res["allowed"])

                    replay_res = await sc.request_lease(
                        "transfer_funds", wire_args, ciso_approval_tokens=[tok_a1, tok_b]
                    )
                    self.assertFalse(replay_res["allowed"])
                    self.assertEqual(replay_res["reason"], "ciso_approval_replay_blocked")
                finally:
                    await sidecar.stop()

        asyncio.run(_scenario())

    @mark_executor
    def test_10_thread_concurrent_ciso_token_replay_and_audit_ledger_integrity(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            ledger = HashChainedAuditLog(Path(tmpdir) / "concurrent.jsonl")
            console = CisoApprovalConsole(secrets.token_bytes(32))
            digest = "f" * 64
            token = console.sign_direct("transfer_funds", digest, operator_id="ciso@tg.io")

            barrier = threading.Barrier(10)

            def _race(idx: int) -> bool:
                barrier.wait(timeout=5)
                ok = console.verify_approval(token, "transfer_funds", digest)
                ledger.append("ciso_race", "transfer_funds", digest, "p" * 64, ok, f"worker-{idx}")
                return ok

            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
                outcomes = list(pool.map(_race, range(10)))

            self.assertEqual(outcomes.count(True), 1, f"Expected exactly 1 winner, got {outcomes}")
            self.assertEqual(outcomes.count(False), 9)
            valid, count, _, err = HashChainedAuditLog.verify_file(ledger.ledger_path)
            self.assertTrue(valid, err)
            self.assertEqual(count, 10)


if __name__ == "__main__":
    unittest.main()
