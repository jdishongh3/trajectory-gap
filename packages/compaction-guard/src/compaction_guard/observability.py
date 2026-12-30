"""Hash-Chained Tamper-Evident Audit Ledger, Terminal Sanitization, OpenTelemetry Spans, and S3 Object-Lock WORM Notarizer."""

from __future__ import annotations

import base64
import hashlib
import hmac
import importlib
import json
import logging
import os
import re
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .policy_gate import canonical_json, sha256_hex

GENESIS_HASH = "0" * 64
_LOGGER = logging.getLogger(__name__)
_SAFE_CHECKPOINT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_BIDI_AND_INVISIBLE_CODEPOINTS = frozenset({
    0x00AD,  # Soft hyphen
    0x034F,  # Combining grapheme joiner
    0x061C,  # Arabic letter mark
    0x180E,  # Mongolian vowel separator
    0x200B, 0x200C, 0x200D, 0x200E, 0x200F,  # Zero-width & directional marks
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,  # BiDi overrides (Trojan Source)
    0x2060, 0x2066, 0x2067, 0x2068, 0x2069,  # Word joiner & BiDi isolates
    0xFEFF,  # BOM / ZWNBSP
})


def sanitize_terminal_text(value: Any, max_len: int = 240) -> str:
    """
    Neutralize ANSI CSI/OSC-52 escape sequences, C0/C1 control characters,
    Trojan-Source Unicode BiDi overrides, and Unicode Tag codepoints before terminal display.
    """
    text = value if isinstance(value, str) else str(value)
    out_chars: list[str] = []
    for ch in text:
        cp = ord(ch)
        if cp < 0x20 or cp == 0x7F or (0x80 <= cp <= 0x9F):
            out_chars.append(f"<0x{cp:02x}>")
        elif cp in _BIDI_AND_INVISIBLE_CODEPOINTS or (0xE0000 <= cp <= 0xE007F):
            out_chars.append(f"<U+{cp:04X}>")
        else:
            out_chars.append(ch)
    cleaned = "".join(out_chars)
    if len(cleaned) > max_len:
        return cleaned[:max_len] + "...[truncated]"
    return cleaned


@dataclass
class SpanRecord:
    name: str
    attributes: dict[str, Any]
    started_ns: int
    ended_ns: int | None = None
    _otel_span: Any | None = field(default=None, repr=False, compare=False)

    def set_attribute(self, key: str, value: Any) -> None:
        self.attributes[key] = value
        if self._otel_span is not None:
            try:
                self._otel_span.set_attribute(key, value)
            except (AttributeError, RuntimeError, TypeError, ValueError) as exc:
                _LOGGER.debug("OpenTelemetry span.set_attribute failed: %s", exc)

    def end(self) -> None:
        self.ended_ns = time.time_ns()
        if self._otel_span is not None:
            try:
                self._otel_span.end()
            except (AttributeError, RuntimeError, TypeError, ValueError) as exc:
                _LOGGER.debug("OpenTelemetry span.end failed: %s", exc)
            self._otel_span = None


class TelemetryTracer:
    """OpenTelemetry-compatible span emitter with built-in deterministic recorder fallback."""

    def __init__(self, service_name: str = "trajectorygate.compaction_guard") -> None:
        self.service_name = service_name
        self.recorded_spans: list[SpanRecord] = []
        self._lock = threading.Lock()
        self._otel_tracer: Any = None
        try:
            trace = importlib.import_module("opentelemetry.trace")
            self._otel_tracer = trace.get_tracer(service_name)
        except (ImportError, AttributeError):
            self._otel_tracer = None

    def start_span(self, name: str, attributes: dict[str, Any] | None = None) -> SpanRecord:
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

    def body_without_hash(self) -> dict[str, Any]:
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

    def to_dict(self) -> dict[str, Any]:
        d = self.body_without_hash()
        d["entry_hash"] = self.entry_hash
        return d


class HashChainedAuditLog:
    """Thread-safe, crash-durable append-only SHA-256 hash-chained JSONL ledger."""

    def __init__(
        self,
        ledger_path: Path | str,
        *,
        fsync: bool = True,
        recover_existing: bool = False,
    ) -> None:
        self.ledger_path = Path(ledger_path)
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        self._fsync = fsync
        self._lock = threading.Lock()
        self._seq = 0
        self._head_hash = GENESIS_HASH
        self._torn_tail_bytes_repaired = 0

        if recover_existing and self.ledger_path.exists():
            self._repair_torn_tail_if_present()

        if self.ledger_path.exists() and self.ledger_path.stat().st_size > 0:
            ok, count, head, err = self.verify_file(self.ledger_path)
            if not ok:
                raise RuntimeError(f"Refusing to open corrupted audit ledger: {err}")
            self._seq = count
            self._head_hash = head

    def _repair_torn_tail_if_present(self) -> None:
        """Truncate an uncommitted trailing partial line lacking a newline after power loss."""
        raw = self.ledger_path.read_bytes()
        if not raw:
            return
        last_nl = raw.rfind(b"\n")
        valid_end = (last_nl + 1) if last_nl >= 0 else 0
        if valid_end < len(raw):
            repaired_delta = len(raw) - valid_end
            flags = os.O_RDWR | int(getattr(os, "O_BINARY", 0)) | int(getattr(os, "O_CLOEXEC", 0))
            fd = os.open(self.ledger_path, flags, 0o600)
            try:
                os.ftruncate(fd, valid_end)
                if self._fsync:
                    os.fsync(fd)
            finally:
                os.close(fd)
            self._torn_tail_bytes_repaired += repaired_delta

    @property
    def torn_tail_bytes_repaired(self) -> int:
        return self._torn_tail_bytes_repaired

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
            draft: dict[str, Any] = {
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
            entry = AuditEntry(
                seq=next_seq,
                timestamp_ns=ts_ns,
                event_type=event_type,
                tool_name=tool_name,
                args_sha256=args_sha256,
                policy_hash=policy_hash,
                allowed=allowed,
                reason=reason,
                compaction_epoch=compaction_epoch,
                prev_hash=self._head_hash,
                entry_hash=digest,
            )
            with self.ledger_path.open("a", encoding="utf-8") as fh:
                fh.write(canonical_json(entry.to_dict()).decode("utf-8") + "\n")
                fh.flush()
                if self._fsync:
                    os.fsync(fh.fileno())
            self._seq = next_seq
            self._head_hash = digest
            return entry

    @staticmethod
    def verify_file(path: Path | str) -> tuple[bool, int, str, str | None]:
        """Verify entire hash-chained JSONL file. Returns (valid, entry_count, head_hash, error_msg)."""
        p = Path(path)
        if not p.exists():
            return False, 0, GENESIS_HASH, "ledger_file_missing"
        prev = GENESIS_HASH
        expected_seq = 1
        try:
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
                    try:
                        recomputed = sha256_hex(canonical_json(body))
                    except (TypeError, ValueError) as exc:
                        return False, expected_seq - 1, prev, f"non_canonical_row_at_seq_{expected_seq}:{exc}"
                    if not hmac.compare_digest(recomputed, claimed_hash):
                        return False, expected_seq - 1, prev, f"entry_hash_tampered_at_seq_{expected_seq}"

                    prev = claimed_hash
                    expected_seq += 1
        except UnicodeDecodeError as exc:
            return False, expected_seq - 1, prev, f"invalid_utf8_in_ledger:{exc}"

        return True, expected_seq - 1, prev, None


class S3WormNotarizer:
    """WORM S3 Object-Lock notarizer with SSE-KMS encryption and offline airgapped spool fallback."""

    def __init__(
        self,
        bucket_name: str,
        kms_key_arn: str,
        retention_days: int = 365,
        mode: str = "COMPLIANCE",
        s3_client: Any | None = None,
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

    def notarize_checkpoint(self, ledger_path: Path | str, checkpoint_id: str) -> dict[str, Any]:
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

        envelope: dict[str, Any] = {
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
            receipt_bytes = canonical_json({**envelope, "status": "spooled_offline"})
            fd, tmp_name = tempfile.mkstemp(
                prefix=f".{spool_file.name}.", suffix=".tmp", dir=str(self.spool_dir)
            )
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(receipt_bytes)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_name, spool_file)
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
            envelope["status"] = "spooled_offline"
            envelope["spool_receipt"] = str(spool_file)

        return envelope
