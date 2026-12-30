"""
Crash-Safe SQLite WAL Persistent Hash-Chained Audit Ledger & State Store.

Eliminates ephemeral in-memory state resets across container/pod restarts:
  - Uses Python stdlib `sqlite3` in WAL mode (`PRAGMA journal_mode=WAL`, `synchronous=FULL`)
    with zero external database dependencies.
  - Persists `PendingCommitRecord` proposals, consumed single-use HITL token digests,
    enrolled operator Passkey credentials (including monotonic `sign_count`), and consumed
    WebAuthn challenges atomically across restarts.
  - Maintains an append-only, SHA-256 hash-chained `audit_events` ledger (`prev_hash -> event_hash`,
    optionally HMAC-sealed) with `verify_chain()` detecting any direct SQLite tampering.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
import weakref
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict

_GENESIS_HASH = "0" * 64


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_canonical(obj: Any) -> str:
    blob = json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


class AuditLedgerEvent(BaseModel):
    """Tamper-evident hash-chained audit event persisted in SQLite WAL."""

    model_config = ConfigDict(frozen=True)

    seq: int
    timestamp_utc: str
    event_type: str
    severity: str  # INFO | MEDIUM | HIGH | CRITICAL
    actor: str
    action_id: str | None = None
    tool_name: str | None = None
    atlas_technique: str | None = None
    detail: str
    metadata: dict[str, Any] = {}
    prev_hash: str
    event_hash: str
    event_hmac: str | None = None


class SQLiteAuditLedger:
    """
    Thread-safe SQLite WAL persistent store for TrajectoryGate proposals, Passkey credentials,
    consumed single-use tokens, and hash-chained forensic audit logs.
    """

    def __init__(
        self,
        db_path: str | Path,
        *,
        signing_key: bytes | None = None,
    ) -> None:
        self._db_path = str(db_path)
        self._signing_key = signing_key
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False, timeout=30.0)
        self._conn.row_factory = sqlite3.Row
        self._finalizer = weakref.finalize(self, self._conn.close)
        self._init_schema()

    @property
    def db_path(self) -> str:
        return self._db_path

    def close(self) -> None:
        with self._lock:
            if self._finalizer.alive:
                self._finalizer()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            if self._db_path != ":memory:":
                cur.execute("PRAGMA journal_mode=WAL;")
                cur.execute("PRAGMA synchronous=FULL;")
                cur.execute("PRAGMA busy_timeout=30000;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS proposals (
                    action_id TEXT PRIMARY KEY,
                    record_json TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL,
                    status TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS consumed_tokens (
                    token_sha256 TEXT PRIMARY KEY,
                    consumed_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS passkey_credentials (
                    credential_id TEXT PRIMARY KEY,
                    operator_name TEXT NOT NULL,
                    public_key_sec1_b64url TEXT NOT NULL,
                    sign_count INTEGER NOT NULL DEFAULT 0,
                    registered_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS used_challenges (
                    challenge_b64url TEXT PRIMARY KEY,
                    used_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS rbac_keys (
                    key_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action_id TEXT,
                    tool_name TEXT,
                    atlas_technique TEXT,
                    detail TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL,
                    event_hmac TEXT
                );
                """
            )
            self._conn.commit()

    # ---- Proposals Persistence ----

    def insert_proposal(self, action_id: str, record_json: str, created_at_utc: str, status: str) -> None:
        with self._lock:
            try:
                self._conn.execute(
                    "INSERT INTO proposals(action_id, record_json, created_at_utc, status) VALUES (?, ?, ?, ?)",
                    (action_id, record_json, created_at_utc, status),
                )
                self._conn.commit()
            except sqlite3.IntegrityError as exc:
                raise FileExistsError(
                    f"Duplicate action_id cannot overwrite existing persistent record: {action_id}"
                ) from exc

    def update_proposal(self, action_id: str, record_json: str, status: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE proposals SET record_json = ?, status = ? WHERE action_id = ?",
                (record_json, status, action_id),
            )
            self._conn.commit()

    def load_all_proposals(self) -> list[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT record_json FROM proposals ORDER BY rowid ASC"
            ).fetchall()
            return [str(r["record_json"]) for r in rows]

    # ---- Single-Use Token Persistence ----

    def is_token_consumed(self, token: str) -> bool:
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM consumed_tokens WHERE token_sha256 = ?", (digest,)
            ).fetchone()
            return row is not None

    def mark_token_consumed(self, token: str) -> None:
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with self._lock:
            self._conn.execute(
                "INSERT OR IGNORE INTO consumed_tokens(token_sha256, consumed_at_utc) VALUES (?, ?)",
                (digest, _utc_now()),
            )
            self._conn.commit()

    def load_consumed_token_hashes(self) -> set[str]:
        with self._lock:
            rows = self._conn.execute("SELECT token_sha256 FROM consumed_tokens").fetchall()
            return {str(r["token_sha256"]) for r in rows}

    # ---- Passkey Credentials & Challenges Persistence ----

    def insert_passkey(
        self, credential_id: str, operator_name: str, public_key_sec1_b64url: str, sign_count: int
    ) -> None:
        with self._lock:
            try:
                self._conn.execute(
                    """
                    INSERT INTO passkey_credentials(
                        credential_id, operator_name, public_key_sec1_b64url, sign_count, registered_at_utc
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (credential_id, operator_name, public_key_sec1_b64url, sign_count, _utc_now()),
                )
                self._conn.commit()
            except sqlite3.IntegrityError as exc:
                raise FileExistsError(
                    f"Passkey credential already registered: {credential_id}"
                ) from exc

    def update_passkey_sign_count(self, credential_id: str, new_sign_count: int) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE passkey_credentials SET sign_count = ? WHERE credential_id = ?",
                (new_sign_count, credential_id),
            )
            self._conn.commit()

    def load_all_passkeys(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT credential_id, operator_name, public_key_sec1_b64url, sign_count FROM passkey_credentials ORDER BY rowid ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    def mark_challenge_used(self, challenge_b64url: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR IGNORE INTO used_challenges(challenge_b64url, used_at_utc) VALUES (?, ?)",
                (challenge_b64url, _utc_now()),
            )
            self._conn.commit()

    def load_used_challenges(self) -> set[str]:
        with self._lock:
            rows = self._conn.execute("SELECT challenge_b64url FROM used_challenges").fetchall()
            return {str(r["challenge_b64url"]) for r in rows}

    # ---- Multi-Tenant RBAC API Keys Persistence ----

    def insert_rbac_key(self, key_id: str, tenant_id: str, record_json: str, revoked: bool = False) -> None:
        with self._lock:
            try:
                self._conn.execute(
                    "INSERT INTO rbac_keys(key_id, tenant_id, record_json, revoked) VALUES (?, ?, ?, ?)",
                    (key_id, tenant_id, record_json, 1 if revoked else 0),
                )
                self._conn.commit()
            except sqlite3.IntegrityError as exc:
                raise FileExistsError(f"Duplicate RBAC key_id already persisted: {key_id}") from exc

    def update_rbac_key(self, key_id: str, record_json: str, revoked: bool) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE rbac_keys SET record_json = ?, revoked = ? WHERE key_id = ?",
                (record_json, 1 if revoked else 0, key_id),
            )
            self._conn.commit()

    def load_all_rbac_keys(self) -> list[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT record_json FROM rbac_keys ORDER BY rowid ASC"
            ).fetchall()
            return [str(r["record_json"]) for r in rows]

    # ---- Append-Only Hash-Chained Audit Events ----

    @staticmethod
    def _compute_event_hash(
        *,
        timestamp_utc: str,
        event_type: str,
        severity: str,
        actor: str,
        action_id: str | None,
        tool_name: str | None,
        atlas_technique: str | None,
        detail: str,
        metadata: dict[str, Any],
        prev_hash: str,
    ) -> str:
        return _sha256_canonical(
            {
                "timestamp_utc": timestamp_utc,
                "event_type": event_type,
                "severity": severity,
                "actor": actor,
                "action_id": action_id,
                "tool_name": tool_name,
                "atlas_technique": atlas_technique,
                "detail": detail,
                "metadata": metadata,
                "prev_hash": prev_hash,
            }
        )

    def _compute_event_hmac(self, event_hash: str) -> str | None:
        if self._signing_key is None:
            return None
        return hmac.new(self._signing_key, event_hash.encode("utf-8"), hashlib.sha256).hexdigest()

    def append_event(
        self,
        *,
        event_type: str,
        detail: str,
        severity: str = "INFO",
        actor: str = "system",
        action_id: str | None = None,
        tool_name: str | None = None,
        atlas_technique: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> AuditLedgerEvent:
        ts = _utc_now()
        meta = dict(metadata or {})
        meta_json = json.dumps(meta, sort_keys=True, separators=(",", ":"), allow_nan=False)

        with self._lock:
            started_immediate = False
            try:
                if not self._conn.in_transaction:
                    self._conn.execute("BEGIN IMMEDIATE")
                    started_immediate = True
                row = self._conn.execute(
                    "SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                prev_hash = str(row["event_hash"]) if row is not None else _GENESIS_HASH
                ev_hash = self._compute_event_hash(
                    timestamp_utc=ts,
                    event_type=event_type,
                    severity=severity,
                    actor=actor,
                    action_id=action_id,
                    tool_name=tool_name,
                    atlas_technique=atlas_technique,
                    detail=detail,
                    metadata=meta,
                    prev_hash=prev_hash,
                )
                ev_hmac = self._compute_event_hmac(ev_hash)
                cur = self._conn.execute(
                    """
                    INSERT INTO audit_events(
                        timestamp_utc, event_type, severity, actor, action_id, tool_name,
                        atlas_technique, detail, metadata_json, prev_hash, event_hash, event_hmac
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ts,
                        event_type,
                        severity,
                        actor,
                        action_id,
                        tool_name,
                        atlas_technique,
                        detail,
                        meta_json,
                        prev_hash,
                        ev_hash,
                        ev_hmac,
                    ),
                )
                self._conn.commit()
                seq = int(cur.lastrowid or 0)
            except Exception:
                if started_immediate or self._conn.in_transaction:
                    self._conn.rollback()
                raise

        return AuditLedgerEvent(
            seq=seq,
            timestamp_utc=ts,
            event_type=event_type,
            severity=severity,
            actor=actor,
            action_id=action_id,
            tool_name=tool_name,
            atlas_technique=atlas_technique,
            detail=detail,
            metadata=meta,
            prev_hash=prev_hash,
            event_hash=ev_hash,
            event_hmac=ev_hmac,
        )

    def list_events(self, limit: int | None = 1000) -> list[AuditLedgerEvent]:
        with self._lock:
            if limit is None:
                rows = self._conn.execute(
                    """
                    SELECT seq, timestamp_utc, event_type, severity, actor, action_id, tool_name,
                           atlas_technique, detail, metadata_json, prev_hash, event_hash, event_hmac
                    FROM audit_events
                    ORDER BY seq ASC
                    """
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT seq, timestamp_utc, event_type, severity, actor, action_id, tool_name,
                           atlas_technique, detail, metadata_json, prev_hash, event_hash, event_hmac
                    FROM audit_events
                    ORDER BY seq ASC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            events: list[AuditLedgerEvent] = []
            for r in rows:
                events.append(
                    AuditLedgerEvent(
                        seq=int(r["seq"]),
                        timestamp_utc=str(r["timestamp_utc"]),
                        event_type=str(r["event_type"]),
                        severity=str(r["severity"]),
                        actor=str(r["actor"]),
                        action_id=r["action_id"],
                        tool_name=r["tool_name"],
                        atlas_technique=r["atlas_technique"],
                        detail=str(r["detail"]),
                        metadata=json.loads(str(r["metadata_json"])),
                        prev_hash=str(r["prev_hash"]),
                        event_hash=str(r["event_hash"]),
                        event_hmac=r["event_hmac"],
                    )
                )
            return events

    def count_events_by_type(self) -> dict[str, int]:
        """Return aggregate event counts grouped by `event_type` directly in SQLite (O(1) memory)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT event_type, COUNT(*) AS cnt FROM audit_events GROUP BY event_type"
            ).fetchall()
            return {str(r["event_type"]): int(r["cnt"]) for r in rows}

    def verify_chain(self) -> tuple[bool, list[str]]:
        """Verify every audit event hash, predecessor link, and optional HMAC seal from genesis."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT seq, timestamp_utc, event_type, severity, actor, action_id, tool_name,
                       atlas_technique, detail, metadata_json, prev_hash, event_hash, event_hmac
                FROM audit_events
                ORDER BY seq ASC
                """
            ).fetchall()

        issues: list[str] = []
        expected_prev = _GENESIS_HASH

        for r in rows:
            seq = int(r["seq"])
            prev_hash = str(r["prev_hash"])
            event_hash = str(r["event_hash"])
            event_hmac = r["event_hmac"]
            if not hmac.compare_digest(prev_hash, expected_prev):
                issues.append(f"seq_{seq}:broken_prev_hash_link")
            try:
                metadata = json.loads(str(r["metadata_json"]))
                if not isinstance(metadata, dict):
                    raise ValueError("metadata_json must be a JSON object")
                recomputed = self._compute_event_hash(
                    timestamp_utc=str(r["timestamp_utc"]),
                    event_type=str(r["event_type"]),
                    severity=str(r["severity"]),
                    actor=str(r["actor"]),
                    action_id=r["action_id"],
                    tool_name=r["tool_name"],
                    atlas_technique=r["atlas_technique"],
                    detail=str(r["detail"]),
                    metadata=metadata,
                    prev_hash=prev_hash,
                )
            except (json.JSONDecodeError, TypeError, ValueError):
                issues.append(f"seq_{seq}:corrupt_metadata_json")
                expected_prev = event_hash
                continue
            if not hmac.compare_digest(recomputed, event_hash):
                issues.append(f"seq_{seq}:event_hash_tampered")
            if self._signing_key is not None:
                expected_mac = self._compute_event_hmac(recomputed)
                if not event_hmac or not expected_mac or not hmac.compare_digest(
                    str(event_hmac), expected_mac
                ):
                    issues.append(f"seq_{seq}:event_hmac_mismatch")
            expected_prev = event_hash

        return (len(issues) == 0), issues
