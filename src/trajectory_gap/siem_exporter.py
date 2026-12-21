"""
Enterprise SIEM (CEF / MITRE ATLAS JSONL) & OpenTelemetry (`OTLP/HTTP` JSON) Exporter.

Converts TrajectoryGate's hash-chained `AuditLedgerEvent` stream into production-ready
security telemetry formats with zero external dependencies:
  - **CEF (Common Event Format):** Splunk, Microsoft Sentinel, QRadar, ArcSight
  - **JSONL (NDJSON):** Elastic, CrowdStrike LogScale, Snowflake, BigQuery
  - **OTLP/HTTP JSON (`resourceSpans`):** Datadog, Grafana Tempo, Honeycomb, Jaeger
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from trajectory_gap._version import __version__
from trajectory_gap.audit_ledger import AuditLedgerEvent

_CEF_SEVERITY_MAP: dict[str, int] = {
    "INFO": 3,
    "MEDIUM": 5,
    "HIGH": 8,
    "CRITICAL": 10,
}

_DEFAULT_ATLAS_MAP: dict[str, str] = {
    "PROPOSAL_SUBMITTED": "AML.T0048",
    "COMMIT_REJECTED": "AML.T0051",
    "TOCTOU_BLOCKED": "AML.T0051.001",
    "REPLAY_BLOCKED": "AML.T0048",
    "RUG_PULL_BLOCKED": "AML.T0054",
    "PASSKEY_FAILED": "AML.T0048",
    "MEMORY_ROLLBACK": "AML.T0051",
}


def _cef_escape_header(val: str) -> str:
    return val.replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _cef_escape_ext(val: str) -> str:
    return (
        val.replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def format_event_cef(event: AuditLedgerEvent) -> str:
    """Format a single `AuditLedgerEvent` as a spec-compliant CEF v0 line."""
    sev_num = _CEF_SEVERITY_MAP.get(event.severity.upper(), 5)
    atlas = event.atlas_technique or _DEFAULT_ATLAS_MAP.get(event.event_type, "AML.T0048")
    ext_pairs: list[tuple[str, str]] = [
        ("rt", event.timestamp_utc),
        ("suser", event.actor),
        ("msg", event.detail),
        ("cs1Label", "ActionID"),
        ("cs1", event.action_id or "none"),
        ("cs2Label", "ToolName"),
        ("cs2", event.tool_name or "none"),
        ("cs3Label", "MITRE_ATLAS"),
        ("cs3", atlas),
        ("cs4Label", "EventHash"),
        ("cs4", event.event_hash),
        ("cn1Label", "LedgerSeq"),
        ("cn1", str(event.seq)),
    ]
    ext_str = " ".join(f"{k}={_cef_escape_ext(v)}" for k, v in ext_pairs)
    header = "|".join(
        [
            "CEF:0",
            "TrajectoryGate",
            "trajectory-gap",
            __version__,
            _cef_escape_header(event.event_type),
            _cef_escape_header(event.event_type),
            str(sev_num),
        ]
    )
    return f"{header}|{ext_str}"


def export_events_cef(events: list[AuditLedgerEvent]) -> str:
    """Render a list of `AuditLedgerEvent`s as newline-delimited CEF records."""
    return "\n".join(format_event_cef(ev) for ev in events) + ("\n" if events else "")


def export_events_jsonl(events: list[AuditLedgerEvent]) -> str:
    """Render a list of `AuditLedgerEvent`s as MITRE ATLAS-enriched NDJSON lines."""
    lines: list[str] = []
    for ev in events:
        atlas = ev.atlas_technique or _DEFAULT_ATLAS_MAP.get(ev.event_type, "AML.T0048")
        record = {
            "schema": "trajectorygate.audit.v1",
            "seq": ev.seq,
            "timestamp_utc": ev.timestamp_utc,
            "event_type": ev.event_type,
            "severity": ev.severity,
            "actor": ev.actor,
            "action_id": ev.action_id,
            "tool_name": ev.tool_name,
            "mitre_atlas": atlas,
            "detail": ev.detail,
            "metadata": ev.metadata,
            "prev_hash": ev.prev_hash,
            "event_hash": ev.event_hash,
            "event_hmac": ev.event_hmac,
        }
        lines.append(json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False))
    return "\n".join(lines) + ("\n" if lines else "")


def _iso_to_unix_nanos(ts_utc: str) -> str:
    try:
        dt = datetime.strptime(ts_utc, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return str(int(dt.timestamp() * 1_000_000_000))
    except ValueError:
        return "0"


def build_otlp_trace_payload(
    events: list[AuditLedgerEvent],
    *,
    service_name: str = "trajectorygate-control-plane",
) -> dict[str, Any]:
    """
    Build an OpenTelemetry `OTLP/HTTP` JSON `resourceSpans` payload compatible with Datadog,
    Grafana Tempo, Honeycomb, and standard OTel Collectors.
    """
    spans: list[dict[str, Any]] = []
    for ev in events:
        trace_seed = ev.action_id or f"ledger-seq-{ev.seq}"
        trace_id = hashlib.sha256(trace_seed.encode("utf-8")).hexdigest()[:32]
        span_id = ev.event_hash[:16]
        start_ns = _iso_to_unix_nanos(ev.timestamp_utc)
        atlas = ev.atlas_technique or _DEFAULT_ATLAS_MAP.get(ev.event_type, "AML.T0048")
        is_error = ev.severity.upper() in ("HIGH", "CRITICAL") or "BLOCKED" in ev.event_type or "FAILED" in ev.event_type

        attrs: list[dict[str, Any]] = [
            {"key": "trajectorygate.seq", "value": {"intValue": str(ev.seq)}},
            {"key": "trajectorygate.event_type", "value": {"stringValue": ev.event_type}},
            {"key": "trajectorygate.severity", "value": {"stringValue": ev.severity}},
            {"key": "trajectorygate.actor", "value": {"stringValue": ev.actor}},
            {"key": "trajectorygate.mitre_atlas", "value": {"stringValue": atlas}},
            {"key": "trajectorygate.event_hash", "value": {"stringValue": ev.event_hash}},
            {"key": "trajectorygate.detail", "value": {"stringValue": ev.detail}},
        ]
        if ev.action_id:
            attrs.append({"key": "trajectorygate.action_id", "value": {"stringValue": ev.action_id}})
        if ev.tool_name:
            attrs.append({"key": "trajectorygate.tool_name", "value": {"stringValue": ev.tool_name}})

        spans.append(
            {
                "traceId": trace_id,
                "spanId": span_id,
                "name": f"trajectorygate.{ev.event_type.lower()}",
                "kind": 2,  # SPAN_KIND_SERVER
                "startTimeUnixNano": start_ns,
                "endTimeUnixNano": start_ns,
                "attributes": attrs,
                "status": {
                    "code": 2 if is_error else 1,  # 2=ERROR, 1=OK
                    "message": ev.detail if is_error else "",
                },
            }
        )

    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": service_name}},
                        {"key": "service.version", "value": {"stringValue": __version__}},
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {"name": "trajectory_gap.siem_exporter", "version": __version__},
                        "spans": spans,
                    }
                ],
            }
        ]
    }
