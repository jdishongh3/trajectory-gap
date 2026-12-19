"""
Defensive Endpoint Hardening & Transport-Parity Configuration Audit Schema.
Repository: https://github.com/jdishongh3/trajectory-gap
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict


class EndpointPostureVerdict(BaseModel):
    model_config = ConfigDict(frozen=True)

    hardened: bool
    lockdown_mode_enabled: bool
    matched_stix_indicators: int
    unexpected_av_grants: tuple[str, ...]
    notes: tuple[str, ...]


def audit_endpoint_forensic_summary(
    *,
    alerts: list[dict[str, Any]],
    tcc_entries: list[dict[str, Any]],
    approved_av_bundle_ids: set[str] | None = None,
) -> EndpointPostureVerdict:
    allowlist = approved_av_bundle_ids or set()
    lockdown_enabled = False
    matched_iocs = 0

    for alert in alerts:
        if alert.get("matched_indicator") is not None:
            matched_iocs += 1
        event = alert.get("event") or {}
        if event.get("entry") == "LDMGlobalEnabled" and event.get("value") is True:
            lockdown_enabled = True

    unexpected_grants: list[str] = []
    for row in tcc_entries:
        service = str(row.get("service", ""))
        auth_val = str(row.get("auth_value", "")).lower()
        client = str(row.get("client", ""))
        if service in ("kTCCServiceCamera", "kTCCServiceMicrophone") and "allowed" in auth_val:
            if client not in allowlist:
                unexpected_grants.append(f"{client}:{service}")

    notes: list[str] = []
    if not lockdown_enabled:
        notes.append("Lockdown Mode flag (LDMGlobalEnabled) was not observed in global preferences.")
    if matched_iocs > 0:
        notes.append(f"Detected {matched_iocs} matched threat-intelligence indicators requiring IR.")
    if unexpected_grants:
        notes.append("Non-allowlisted apps hold active camera or microphone TCC grants.")

    hardened = lockdown_enabled and matched_iocs == 0 and len(unexpected_grants) == 0
    return EndpointPostureVerdict(
        hardened=hardened,
        lockdown_mode_enabled=lockdown_enabled,
        matched_stix_indicators=matched_iocs,
        unexpected_av_grants=tuple(sorted(set(unexpected_grants))),
        notes=tuple(notes),
    )


if __name__ == "__main__":
    sample_alerts = [
        {
            "level": "INFORMATIONAL",
            "module": "global_preferences",
            "message": "Lockdown mode enabled",
            "event": {"entry": "LDMGlobalEnabled", "value": True},
            "matched_indicator": None,
        }
    ]
    sample_tcc = [
        {"service": "kTCCServiceCamera", "client": "com.google.Maps", "auth_value": "denied"},
        {"service": "kTCCServiceMicrophone", "client": "com.amazon.Amazon", "auth_value": "denied"},
    ]
    print(audit_endpoint_forensic_summary(alerts=sample_alerts, tcc_entries=sample_tcc))
