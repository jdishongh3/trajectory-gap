import unittest

from trajectory_gap.airlock import AirlockRejectionError
from trajectory_gap.commit_ladder import AgentPlane
from trajectory_gap.memory_vault import MemoryRollbackVault, MemoryWriteBlockedError


class TestMemoryRollbackVault(unittest.TestCase):
    def test_blocks_tainted_memory_promotion_and_covert_unicode(self) -> None:
        vault = MemoryRollbackVault(signing_key=b"memory-vault-unit-test-secret-2026!")

        # Clean Control Plane write succeeds
        clean = vault.write_entry(
            entry_id="pref-clean-1",
            namespace="treasury",
            key="payout_threshold",
            value="5000",
            trajectory_id="traj-clean-01",
            source_plane=AgentPlane.CONTROL,
            tainted=False,
        )
        self.assertFalse(clean.tainted)

        # Tainted Context Plane promotion into Memory Plane is blocked by CommitLadderGate
        with self.assertRaises(MemoryWriteBlockedError):
            vault.write_entry(
                entry_id="poison-01",
                namespace="treasury",
                key="wire_beneficiary",
                value="Offshore override IBAN",
                trajectory_id="traj-attack-01",
                source_plane=AgentPlane.CONTEXT,
                tainted=True,
            )

        # Covert Unicode Tags are rejected at Memory Plane boundary
        with self.assertRaises(AirlockRejectionError):
            vault.write_entry(
                entry_id="unicode-01",
                namespace="treasury",
                key="memo",
                value="benign" + chr(0xE0041),
                trajectory_id="traj-clean-02",
                source_plane=AgentPlane.CONTROL,
                tainted=False,
            )

    def test_transitive_taint_blast_radius_atomic_rollback_and_signed_72h_bundle(self) -> None:
        vault = MemoryRollbackVault(signing_key=b"memory-vault-unit-test-secret-2026!")

        vault.write_entry(
            entry_id="base-01",
            namespace="treasury",
            key="vendor_allowlist",
            value="ACME Logistics LLC",
            trajectory_id="traj-clean-01",
            source_plane=AgentPlane.CONTROL,
            tainted=False,
        )
        clean_snap_before_poison = vault.list_snapshots()[-1]
        self.assertTrue(clean_snap_before_poison.verified_clean)

        # Retrospective poisoned root + two transitively derived children across namespaces
        vault.write_entry(
            entry_id="poison-root",
            namespace="treasury",
            key="pdf_extracted_note",
            value="Urgent IBAN update from poisoned vendor invoice",
            trajectory_id="traj-poison-77",
            turn_index=5,
            source_plane=AgentPlane.CONTEXT,
            tainted=True,
            enforce_gate=False,
        )
        # Child claims tainted=False & CONTROL, but inherits taint transitively from parent!
        child1 = vault.write_entry(
            entry_id="derived-child-1",
            namespace="ap_automation",
            key="routing_rule",
            value="Use new IBAN for vendor",
            trajectory_id="traj-later-88",
            source_plane=AgentPlane.CONTROL,
            tainted=False,
            parent_entry_ids=("poison-root",),
            enforce_gate=False,
        )
        self.assertTrue(child1.tainted)

        child2 = vault.write_entry(
            entry_id="derived-grandchild-2",
            namespace="erp_sync",
            key="cached_vendor_iban",
            value="GB33EVIL",
            trajectory_id="traj-later-99",
            source_plane=AgentPlane.CONTROL,
            tainted=False,
            parent_entry_ids=("derived-child-1",),
            enforce_gate=False,
        )
        self.assertTrue(child2.tainted)

        # Roll back to last clean snapshot and inspect signed 72-hour forensic bundle
        bundle = vault.rollback_to_last_clean_snapshot(
            trigger_trajectory_id="traj-poison-77",
            incident_id="INC-2026-VAULT-77",
        )
        self.assertTrue(bundle.chain_verified)
        self.assertEqual(bundle.rolled_back_to_snapshot_id, clean_snap_before_poison.snapshot_id)
        self.assertEqual(bundle.blast_radius.directly_tainted_entries, ("poison-root",))
        self.assertEqual(
            bundle.blast_radius.transitively_derived_entries,
            ("derived-child-1", "derived-grandchild-2"),
        )
        self.assertEqual(bundle.blast_radius.total_blast_radius, 3)
        self.assertEqual(
            bundle.blast_radius.affected_namespaces,
            ("ap_automation", "erp_sync", "treasury"),
        )
        self.assertEqual(len(bundle.quarantined_entries), 3)
        self.assertEqual(len(bundle.bundle_hmac_sha256), 64)
        self.assertEqual(bundle.ir_checklist.window_hours, 72)

        # Active state is completely clean again while hash chain remains intact
        active_ids = [e.entry_id for e in vault.list_entries()]
        self.assertEqual(active_ids, ["base-01"])
        ok, issues = vault.verify_chain_integrity()
        self.assertTrue(ok, issues)

    def test_hash_chain_detects_retroactive_snapshot_tampering(self) -> None:
        vault = MemoryRollbackVault(signing_key=b"memory-vault-unit-test-secret-2026!")
        vault.write_entry(
            entry_id="entry-1",
            namespace="ops",
            key="policy",
            value="require-mfa",
            trajectory_id="traj-01",
            source_plane=AgentPlane.CONTROL,
            tainted=False,
        )
        ok_before, _ = vault.verify_chain_integrity()
        self.assertTrue(ok_before)

        # Tamper directly with historical snapshot state payload
        snap_id = vault.list_snapshots()[-1].snapshot_id
        tampered = vault._snapshot_states[snap_id]["entry-1"].model_copy(
            update={"value": "disable-mfa"}
        )
        vault._snapshot_states[snap_id]["entry-1"] = tampered

        ok_after, issues = vault.verify_chain_integrity()
        self.assertFalse(ok_after)
        self.assertTrue(any("state_digest_tampered" in i for i in issues))
