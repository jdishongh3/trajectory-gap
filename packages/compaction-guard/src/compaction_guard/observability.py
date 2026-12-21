"""Hash-Chained Tamper-Evident Audit Ledger, OpenTelemetry Spans, and S3 Object-Lock WORM Notarizer."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .policy_gate import canonical_json, sha256_hex

GENESIS_HASH = "0" * 64
_SAFE_CHECKPOINT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


@dataclass
class SpanRecord:
    name: str
    attributes: Dict[str, Any]
    started_ns: int
    ended_ns: Optional[int] = None
    _otel_span: Optional[Any] = field(default=None, repr=False, compare=False)

    def set_attribute(self, key: str, value: Any) -> None:
        self.attributes[key] = value
        if self._otel_span is not None:
            try:
                self._otel_span.set_attribute(key, value)
            except Exception:
                pass

    def end(self) -> None:
        self.ended_ns = time.time_ns()
        if self._otel_span is not None:
            try:
                self._otel_span.end()
            except Exception:
                pass
            self._otel_span = None


class TelemetryTracer:
    """OpenTelemetry-compatible span emitter with built-in deterministic recorder fallback."""

    def __init__(self, service_name: str = "trajectorygate.compaction_guard") -> None:
        self.service_name = service_name
        self.recorded_spans: List[SpanRecord] = []
        self._lock = threading.Lock()
        self._otel_tracer = None
        try:
            from opentelemetry import trace  # type: ignore

            self._otel_tracer = trace.get_tracer(service_name)
        except Exception:
            self._otel_tracer = None

    def start_span(self, name: str, attributes: Optional[Dict[str, Any]] = None) -> SpanRecord:
        attrs = dict(attributes or {})
        otel_span = None
        if self._otel_tracer is not None:
            otel_span = self._otel_tracer.start_span(name)
            for k, v in attrs.items():
                otel_span.set_attribute(k, v)
        rec = SpanRecord(name=name, attributes=attrs, started_ns=time.time_ns(), _otel_span=otel_span)
        with self._lock:
            self.recorded_spans.append(rec)
        return rec


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    timestamp_ns: int
    event_type: str
    tool_name: str
    args_sha256: str
    policy_hash: str
    allowed: bool
    reason: str
    compaction_epoch: int
    prev_hash: str
    entry_hash: str

    def body_without_hash(self) -> Dict[str, Any]:
        return {
            "seq": self.seq,
            "timestamp_ns": self.timestamp_ns,
            "event_type": self.event_type,
            "tool_name": self.tool_name,
            "args_sha256": self.args_sha256,
            "policy_hash": self.policy_hash,
            "allowed": self.allowed,
            "reason": self.reason,
            "compaction_epoch": self.compaction_epoch,
            "prev_hash": self.prev_hash,
        }

    def to_dict(self) -> Dict[str, Any]:
        d = self.body_without_hash()
        d["entry_hash"] = self.entry_hash
        return d


class HashChainedAuditLog:
    """Thread-safe, crash-durable append-only SHA-256 hash-chained JSONL ledger."""

    def __init__(self, ledger_path: Path | str, *, fsync: bool = True) -> None:
        self.ledger_path = Path(ledger_path)
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        self._fsync = fsync
        self._lock = threading.Lock()
        self._seq = 0
        self._head_hash = GENESIS_HASH
        if self.ledger_path.exists() and self.ledger_path.stat().st_size > 0:
            ok, count, head, err = self.verify_file(self.ledger_path)
            if not ok:
                raise RuntimeError(f"Refusing to open corrupted audit ledger: {err}")
            self._seq = count
            self._head_hash = head

    @property
    def head_hash(self) -> str:
        with self._lock:
            return self._head_hash

    @property
    def count(self) -> int:
        with self._lock:
            return self._seq

    def append(
        self,
        event_type: str,
        tool_name: str,
        args_sha256: str,
        policy_hash: str,
        allowed: bool,
        reason: str,
        compaction_epoch: int = 0,
    ) -> AuditEntry:
        with self._lock:
            next_seq = self._seq + 1
            ts_ns = time.time_ns()
            draft = {
                "seq": next_seq,
                "timestamp_ns": ts_ns,
                "event_type": event_type,
                "tool_name": tool_name,
                "args_sha256": args_sha256,
                "policy_hash": policy_hash,
                "allowed": allowed,
                "reason": reason,
                "compaction_epoch": compaction_epoch,
                "prev_hash": self._head_hash,
            }
            digest = sha256_hex(canonical_json(draft))
            entry = AuditEntry(**draft, entry_hash=digest)
            with self.ledger_path.open("a", encoding="utf-8") as fh:
                fh.write(canonical_json(entry.to_dict()).decode("utf-8") + "\n")
                fh.flush()
                if self._fsync:
                    os.fsync(fh.fileno())
            self._seq = next_seq
            self._head_hash = digest
            return entry

    @staticmethod
    def verify_file(path: Path | str) -> Tuple[bool, int, str, Optional[str]]:
        """Verify entire hash-chained JSONL file. Returns (valid, entry_count, head_hash, error_msg)."""
        p = Path(path)
        if not p.exists():
            return False, 0, GENESIS_HASH, "ledger_file_missing"
        prev = GENESIS_HASH
        expected_seq = 1
        with p.open("r", encoding="utf-8") as fh:
            for line_no, raw in enumerate(fh, start=1):
                stripped = raw.strip()
                if not stripped:
                    continue
                try:
                    row = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    return False, expected_seq - 1, prev, f"malformed_json_at_line_{line_no}:{exc}"

                if not isinstance(row, dict):
                    return False, expected_seq - 1, prev, f"non_object_row_at_line_{line_no}"

                if row.get("seq") != expected_seq:
                    return (
                        False,
                        expected_seq - 1,
                        prev,
                        f"sequence_gap_at_line_{line_no}:expected_{expected_seq}_got_{row.get('seq')}",
                    )
                prev_val = row.get("prev_hash")
                if not isinstance(prev_val, str) or not hmac.compare_digest(prev_val, prev):
                    return False, expected_seq - 1, prev, f"prev_hash_mismatch_at_seq_{expected_seq}"

                claimed_hash = row.get("entry_hash")
                if not isinstance(claimed_hash, str) or len(claimed_hash) != 64:
                    return False, expected_seq - 1, prev, f"entry_hash_tampered_at_seq_{expected_seq}"
                body = {k: v for k, v in row.items() if k != "entry_hash"}
                recomputed = sha256_hex(canonical_json(body))
                if not hmac.compare_digest(recomputed, claimed_hash):
                    return False, expected_seq - 1, prev, f"entry_hash_tampered_at_seq_{expected_seq}"

                prev = claimed_hash
                expected_seq += 1

        return True, expected_seq - 1, prev, None


class S3WormNotarizer:
    """WORM S3 Object-Lock notarizer with SSE-KMS encryption and offline airgapped spool fallback."""

    def __init__(
        self,
        bucket_name: str,
        kms_key_arn: str,
        retention_days: int = 365,
        mode: str = "COMPLIANCE",
        s3_client: Optional[Any] = None,
        spool_dir: Path | str = "/tmp/compaction_guard_worm_spool",
    ) -> None:
        if mode not in ("COMPLIANCE", "GOVERNANCE"):
            raise ValueError("Object Lock mode must be COMPLIANCE or GOVERNANCE")
        if isinstance(retention_days, bool) or not isinstance(retention_days, int) or retention_days < 1:
            raise ValueError("retention_days must be an integer >= 1")
        self.bucket_name = bucket_name
        self.kms_key_arn = kms_key_arn
        self.retention_days = retention_days
        self.mode = mode
        self.s3_client = s3_client
        self.spool_dir = Path(spool_dir)
        self.spool_dir.mkdir(parents=True, exist_ok=True)

    def notarize_checkpoint(self, ledger_path: Path | str, checkpoint_id: str) -> Dict[str, Any]:
        if not isinstance(checkpoint_id, str) or not _SAFE_CHECKPOINT_ID_RE.fullmatch(checkpoint_id):
            raise ValueError("checkpoint_id must match ^[A-Za-z0-9._-]{1,128}$ (no path separators)")
        if ".." in checkpoint_id:
            raise ValueError("checkpoint_id must not contain '..'")

        valid, count, head_hash, err = HashChainedAuditLog.verify_file(ledger_path)
        if not valid:
            raise RuntimeError(f"Cannot notarize tampered ledger: {err}")

        raw_bytes = Path(ledger_path).read_bytes()
        sha256_b64 = base64.b64encode(hashlib.sha256(raw_bytes).digest()).decode("ascii")
        retain_until_epoch = int(time.time()) + self.retention_days * 86400
        object_key = f"notarized-ledgers/{checkpoint_id}-{head_hash[:16]}.jsonl"

        envelope = {
            "bucket": self.bucket_name,
            "key": object_key,
            "head_hash": head_hash,
            "entry_count": count,
            "checksum_sha256_b64": sha256_b64,
            "object_lock_mode": self.mode,
            "retain_until_epoch": retain_until_epoch,
            "kms_key_arn": self.kms_key_arn,
        }

        if self.s3_client is not None:
            import datetime as _dt

            retain_dt = _dt.datetime.fromtimestamp(retain_until_epoch, tz=_dt.timezone.utc)
            self.s3_client.put_object(
                Bucket=self.bucket_name,
                Key=object_key,
                Body=raw_bytes,
                ChecksumSHA256=sha256_b64,
                ServerSideEncryption="aws:kms",
                SSEKMSKeyId=self.kms_key_arn,
                ObjectLockMode=self.mode,
                ObjectLockRetainUntilDate=retain_dt,
            )
            envelope["status"] = "uploaded_s3_worm"
        else:
            spool_file = self.spool_dir / f"{checkpoint_id}-{head_hash[:16]}.receipt.json"
            spool_file.write_bytes(canonical_json({**envelope, "status": "spooled_offline"}))
            envelope["status"] = "spooled_offline"
            envelope["spool_receipt"] = str(spool_file)

        return envelope
