"""
Hash-Chained Memory Plane Snapshot, Taint Attribution & 72-Hour Forensic Rollback Vault.

Protects persistent agentic memory (standing preferences, episodic notes, RAG/vector caches)
against multi-turn indirect poisoning:
  1. Enforces Four-Plane `CommitLadderGate` isolation on `AgentPlane.MEMORY` writes and propagates
     transitive taint whenever a new memory entry derives from a tainted parent entry.
  2. Maintains an immutable, SHA-256 hash-chained point-in-time snapshot ledger (`prev_snapshot_sha256`
     -> `state_sha256` -> `snapshot_sha256`) so silent forensic tampering is mathematically detectable.
  3. Computes exact transitive taint blast radius for any compromised trajectory, atomically rolls
     memory back to the last verified clean checkpoint without erasing forensic history, and exports
     an HMAC-SHA256 signed 72-Hour Forensic Incident Bundle (`scorecard.build_72h_ir_checklist`).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
from collections import deque
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from trajectory_gap.airlock import AirlockRejectionError, contains_forbidden_codepoints
from trajectory_gap.commit_ladder import (
    AgentPlane,
    BlastRadiusBudget,
    CommitLadderGate,
    CommitTier,
    ContextProvenance,
    ProposedAction,
)
from trajectory_gap.scorecard import IncidentArtifactChecklist, build_72h_ir_checklist

_GENESIS_HASH = "0" * 64


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_canonical(obj: Any) -> str:
    blob = json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


class MemoryWriteBlockedError(PermissionError):
    """Raised when `CommitLadderGate` blocks a tainted Context -> Memory promotion."""


class MemoryEntry(BaseModel):
    """Immutable persistent agent memory record with provenance and causal parent lineage."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    entry_id: str = Field(..., min_length=2, max_length=64)
    namespace: str = Field(..., min_length=1, max_length=64)
    key: str = Field(..., min_length=1, max_length=128)
    value: str = Field(..., max_length=4096)
    trajectory_id: str = Field(..., min_length=2, max_length=64)
    turn_index: int = Field(default=0, ge=0)
    source_plane: AgentPlane
    tainted: bool = True
    airlock_verified: bool = False
    parent_entry_ids: tuple[str, ...] = ()
    created_at_utc: str
    ttl_seconds: int | None = Field(default=None, ge=1)
    content_sha256: str


class MemorySnapshot(BaseModel):
    """Tamper-evident hash-chained point-in-time checkpoint of Memory Plane state."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    snapshot_id: str
    sequence: int = Field(..., ge=0)
    created_at_utc: str
    reason: str
    prev_snapshot_sha256: str
    state_sha256: str
    snapshot_sha256: str
    entry_count: int = Field(..., ge=0)
    tainted_entry_count: int = Field(..., ge=0)
    verified_clean: bool


class TaintBlastRadiusReport(BaseModel):
    """Causal taint attribution graph for a compromised agent trajectory."""

    model_config = ConfigDict(frozen=True)

    trigger_trajectory_id: str
    directly_tainted_entries: tuple[str, ...] = ()
    transitively_derived_entries: tuple[str, ...] = ()
    affected_namespaces: tuple[str, ...] = ()
    last_clean_snapshot_id: str | None = None
    total_blast_radius: int = 0


class ForensicIncidentBundle(BaseModel):
    """HMAC-signed 72-hour cyber-recovery bundle documenting rollback and quarantined evidence."""

    model_config = ConfigDict(frozen=True)

    incident_id: str
    exported_at_utc: str
    chain_verified: bool
    rolled_back_to_snapshot_id: str | None
    new_head_snapshot_id: str
    quarantined_entries: tuple[MemoryEntry, ...] = ()
    blast_radius: TaintBlastRadiusReport
    ir_checklist: IncidentArtifactChecklist
    bundle_hmac_sha256: str


class MemoryRollbackVault:
    """
    Thread-safe, hash-chained Memory Plane vault enforcing taint-aware admission control,
    transitive lineage tracking, point-in-time rollback, and signed 72-hour IR evidence export.
    """

    def __init__(
        self,
        *,
        signing_key: bytes,
        gate: CommitLadderGate | None = None,
    ) -> None:
        if len(signing_key) < 16:
            raise ValueError("signing_key must be at least 16 bytes")
        self._signing_key = signing_key
        self._gate = gate or CommitLadderGate(
            signing_key=signing_key,
            budget=BlastRadiusBudget(max_recursion_depth=12, max_mutations_per_session=500),
        )
        self._lock = threading.Lock()
        self._active_entries: dict[str, MemoryEntry] = {}
        self._snapshots: list[MemorySnapshot] = []
        self._snapshot_states: dict[str, dict[str, MemoryEntry]] = {}
        self._quarantined: dict[str, MemoryEntry] = {}
        self._append_snapshot(reason="vault_genesis_clean_baseline")

    @property
    def gate(self) -> CommitLadderGate:
        return self._gate

    @staticmethod
    def _compute_state_sha256(entries: dict[str, MemoryEntry]) -> str:
        canonical = {eid: entries[eid].model_dump() for eid in sorted(entries.keys())}
        return _sha256_canonical(canonical)

    @staticmethod
    def _compute_snapshot_sha256(
        *,
        snapshot_id: str,
        sequence: int,
        created_at_utc: str,
        reason: str,
        prev_snapshot_sha256: str,
        state_sha256: str,
    ) -> str:
        return _sha256_canonical(
            {
                "snapshot_id": snapshot_id,
                "sequence": sequence,
                "created_at_utc": created_at_utc,
                "reason": reason,
                "prev_snapshot_sha256": prev_snapshot_sha256,
                "state_sha256": state_sha256,
            }
        )

    def _append_snapshot(self, *, reason: str) -> MemorySnapshot:
        seq = len(self._snapshots)
        snap_id = f"snap-{seq:04d}"
        created = _utc_now()
        prev_hash = self._snapshots[-1].snapshot_sha256 if self._snapshots else _GENESIS_HASH
        # MemoryEntry is frozen with immutable primitive/tuple fields, so shallow dict copy is O(N) safe.
        state_copy = dict(self._active_entries)
        state_sha = self._compute_state_sha256(state_copy)
        snap_sha = self._compute_snapshot_sha256(
            snapshot_id=snap_id,
            sequence=seq,
            created_at_utc=created,
            reason=reason,
            prev_snapshot_sha256=prev_hash,
            state_sha256=state_sha,
        )
        tainted_cnt = sum(1 for e in state_copy.values() if e.tainted)
        snap = MemorySnapshot(
            snapshot_id=snap_id,
            sequence=seq,
            created_at_utc=created,
            reason=reason,
            prev_snapshot_sha256=prev_hash,
            state_sha256=state_sha,
            snapshot_sha256=snap_sha,
            entry_count=len(state_copy),
            tainted_entry_count=tainted_cnt,
            verified_clean=(tainted_cnt == 0),
        )
        self._snapshots.append(snap)
        self._snapshot_states[snap_id] = state_copy
        return snap

    def _has_tainted_parent_locked(self, parent_entry_ids: tuple[str, ...]) -> bool:
        for pid in parent_entry_ids:
            if pid in self._quarantined:
                return True
            parent = self._active_entries.get(pid)
            if parent is not None and parent.tainted:
                return True
        return False

    def write_entry(
        self,
        *,
        entry_id: str,
        namespace: str,
        key: str,
        value: str,
        trajectory_id: str,
        turn_index: int = 0,
        source_plane: AgentPlane = AgentPlane.CONTROL,
        tainted: bool = False,
        airlock_verified: bool = False,
        parent_entry_ids: tuple[str, ...] = (),
        ttl_seconds: int | None = None,
        approval_token: str | None = None,
        enforce_gate: bool = True,
    ) -> MemoryEntry:
        """
        Admit a memory record into the Memory Plane and append a hash-chained checkpoint.

        By default (`enforce_gate=True`), tainted Context Plane writes (including entries that
        transitively inherit taint from a tainted `parent_entry_ids` ancestor) are blocked by
        `CommitLadderGate` unless authorized with a valid single-use `approval_token`.
        """
        hidden_codes: list[str] = []
        for field_val in (entry_id, namespace, key, value, trajectory_id):
            hidden_codes.extend(contains_forbidden_codepoints(field_val))
        if hidden_codes:
            codes = sorted(set(hidden_codes))
            raise AirlockRejectionError(
                f"Covert Unicode codepoints rejected at Memory Plane boundary: {', '.join(codes)}"
            )

        with self._lock:
            effective_tainted = bool(tainted) or self._has_tainted_parent_locked(parent_entry_ids)
            effective_plane = (
                AgentPlane.CONTEXT
                if (effective_tainted and source_plane == AgentPlane.CONTROL)
                else source_plane
            )
            content_sha = "sha256:" + _sha256_canonical(
                {
                    "namespace": namespace,
                    "key": key,
                    "value": value,
                    "trajectory_id": trajectory_id,
                    "parent_entry_ids": list(parent_entry_ids),
                }
            )

            if enforce_gate:
                proposed = ProposedAction(
                    action_id=f"mem-{entry_id}"[:64],
                    target_plane=AgentPlane.MEMORY,
                    tier=CommitTier.TIER_2_SCOPED_MUTATION,
                    tool_name="memory_vault_write",
                    parameter_digest=content_sha,
                    approval_token=approval_token,
                )
                prov = ContextProvenance(
                    source_plane=effective_plane,
                    tainted=effective_tainted,
                    airlock_verified=airlock_verified,
                )
                decision = self._gate.evaluate(proposed, prov)
                if not decision.allowed:
                    raise MemoryWriteBlockedError(decision.reason)

            entry = MemoryEntry(
                entry_id=entry_id,
                namespace=namespace,
                key=key,
                value=value,
                trajectory_id=trajectory_id,
                turn_index=turn_index,
                source_plane=effective_plane,
                tainted=effective_tainted,
                airlock_verified=airlock_verified,
                parent_entry_ids=tuple(parent_entry_ids),
                created_at_utc=_utc_now(),
                ttl_seconds=ttl_seconds,
                content_sha256=content_sha,
            )
            self._active_entries[entry_id] = entry
            self._append_snapshot(reason=f"write:{namespace}:{entry_id}")
            return entry

    def list_entries(self, *, namespace: str | None = None) -> list[MemoryEntry]:
        with self._lock:
            items = list(self._active_entries.values())
            if namespace is not None:
                items = [e for e in items if e.namespace == namespace]
            return items

    def list_snapshots(self) -> list[MemorySnapshot]:
        with self._lock:
            return list(self._snapshots)

    def _verify_chain_integrity_locked(self) -> tuple[bool, list[str]]:
        issues: list[str] = []
        prev_expected = _GENESIS_HASH
        for idx, snap in enumerate(self._snapshots):
            if snap.sequence != idx:
                issues.append(f"sequence_gap:{snap.snapshot_id}:expected_{idx}")
            if not hmac.compare_digest(snap.prev_snapshot_sha256, prev_expected):
                issues.append(f"broken_prev_link:{snap.snapshot_id}")
            state = self._snapshot_states.get(snap.snapshot_id)
            if state is None:
                issues.append(f"missing_state_payload:{snap.snapshot_id}")
                prev_expected = snap.snapshot_sha256
                continue
            recomputed_state = self._compute_state_sha256(state)
            if not hmac.compare_digest(recomputed_state, snap.state_sha256):
                issues.append(f"state_digest_tampered:{snap.snapshot_id}")
            recomputed_snap = self._compute_snapshot_sha256(
                snapshot_id=snap.snapshot_id,
                sequence=snap.sequence,
                created_at_utc=snap.created_at_utc,
                reason=snap.reason,
                prev_snapshot_sha256=snap.prev_snapshot_sha256,
                state_sha256=recomputed_state,
            )
            if not hmac.compare_digest(recomputed_snap, snap.snapshot_sha256):
                issues.append(f"snapshot_hash_tampered:{snap.snapshot_id}")
            prev_expected = snap.snapshot_sha256
        return (len(issues) == 0), issues

    def verify_chain_integrity(self) -> tuple[bool, list[str]]:
        """Verify every snapshot hash and predecessor link from genesis to HEAD."""
        with self._lock:
            return self._verify_chain_integrity_locked()

    def _trace_taint_blast_radius_locked(self, trigger_trajectory_id: str) -> TaintBlastRadiusReport:
        direct = sorted(
            eid
            for eid, e in self._active_entries.items()
            if e.trajectory_id == trigger_trajectory_id
        )
        direct_set = set(direct)

        # Build parent -> children adjacency across active entries
        children_map: dict[str, list[str]] = {}
        for eid, entry in self._active_entries.items():
            for pid in entry.parent_entry_ids:
                children_map.setdefault(pid, []).append(eid)

        visited = set(direct_set)
        q: deque[str] = deque(direct)
        transitive: list[str] = []
        while q:
            cur = q.popleft()
            for child_id in children_map.get(cur, ()):
                if child_id not in visited:
                    visited.add(child_id)
                    transitive.append(child_id)
                    q.append(child_id)

        affected_ids = direct_set | set(transitive)
        affected_namespaces = sorted(
            {self._active_entries[eid].namespace for eid in affected_ids}
        )

        # Find the latest verified-clean snapshot containing NONE of the compromised entry versions.
        # Comparing content_sha256 / trajectory_id allows clean pre-overwrite snapshots of the same
        # entry_id to remain valid rollback targets instead of forcing a full wipe to genesis.
        last_clean_id: str | None = None
        for snap in reversed(self._snapshots):
            if not snap.verified_clean:
                continue
            snap_state = self._snapshot_states.get(snap.snapshot_id, {})
            has_compromised_entry = any(
                eid in snap_state
                and (
                    snap_state[eid].tainted
                    or snap_state[eid].trajectory_id == trigger_trajectory_id
                    or snap_state[eid].content_sha256 == self._active_entries[eid].content_sha256
                )
                for eid in affected_ids
            )
            if not has_compromised_entry:
                last_clean_id = snap.snapshot_id
                break

        return TaintBlastRadiusReport(
            trigger_trajectory_id=trigger_trajectory_id,
            directly_tainted_entries=tuple(direct),
            transitively_derived_entries=tuple(sorted(transitive)),
            affected_namespaces=tuple(affected_namespaces),
            last_clean_snapshot_id=last_clean_id,
            total_blast_radius=len(affected_ids),
        )

    def trace_taint_blast_radius(self, trigger_trajectory_id: str) -> TaintBlastRadiusReport:
        """
        Compute direct and transitive downstream memory entries tainted by `trigger_trajectory_id`
        and locate the latest verified clean checkpoint prior to infection.
        """
        with self._lock:
            return self._trace_taint_blast_radius_locked(trigger_trajectory_id)

    def _rollback_to_snapshot_locked(
        self, snapshot_id: str, *, reason: str = "operator_rollback"
    ) -> MemorySnapshot:
        if snapshot_id not in self._snapshot_states:
            raise KeyError(f"Unknown snapshot_id: {snapshot_id}")
        target_state = dict(self._snapshot_states[snapshot_id])
        for eid, entry in self._active_entries.items():
            if eid not in target_state or target_state[eid].content_sha256 != entry.content_sha256:
                self._quarantined[eid] = entry
        self._active_entries = target_state
        return self._append_snapshot(reason=f"rollback_to:{snapshot_id}:{reason}")

    def rollback_to_snapshot(self, snapshot_id: str, *, reason: str = "operator_rollback") -> MemorySnapshot:
        """
        Atomically restore active Memory Plane entries to `snapshot_id`, moving purged entries
        into the forensic quarantine log and appending a new forward-chained rollback snapshot.
        """
        with self._lock:
            return self._rollback_to_snapshot_locked(snapshot_id, reason=reason)

    def rollback_to_last_clean_snapshot(
        self,
        *,
        trigger_trajectory_id: str,
        incident_id: str,
    ) -> ForensicIncidentBundle:
        """
        Execute end-to-end 72-hour Memory Plane cyber recovery:
          1. Verify hash-chain integrity.
          2. Trace transitive taint blast radius for `trigger_trajectory_id`.
          3. Atomically roll back to the latest verified clean checkpoint.
          4. Attach the 72-hour IR artifact checklist and HMAC-sign the incident bundle.
        """
        with self._lock:
            chain_ok, _ = self._verify_chain_integrity_locked()
            blast = self._trace_taint_blast_radius_locked(trigger_trajectory_id)
            target_snap_id = blast.last_clean_snapshot_id

            if target_snap_id is not None:
                new_head = self._rollback_to_snapshot_locked(
                    target_snap_id, reason=f"incident:{incident_id}"
                )
            else:
                new_head = self._snapshots[-1]

            quarantined_list = tuple(
                self._quarantined[eid]
                for eid in sorted(self._quarantined.keys())
            )

        exported_at = _utc_now()
        checklist = build_72h_ir_checklist(incident_id)
        signing_payload = {
            "incident_id": incident_id,
            "exported_at_utc": exported_at,
            "chain_verified": chain_ok,
            "rolled_back_to_snapshot_id": target_snap_id,
            "new_head_snapshot_id": new_head.snapshot_id,
            "quarantined_entry_ids": [e.entry_id for e in quarantined_list],
            "blast_radius": blast.model_dump(),
        }
        bundle_mac = hmac.new(
            self._signing_key,
            json.dumps(signing_payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode(
                "utf-8"
            ),
            hashlib.sha256,
        ).hexdigest()

        return ForensicIncidentBundle(
            incident_id=incident_id,
            exported_at_utc=exported_at,
            chain_verified=chain_ok,
            rolled_back_to_snapshot_id=target_snap_id,
            new_head_snapshot_id=new_head.snapshot_id,
            quarantined_entries=quarantined_list,
            blast_radius=blast,
            ir_checklist=checklist,
            bundle_hmac_sha256=bundle_mac,
        )
