"""
25-Point Enterprise Agentic Security Scorecard & 72-Hour Volatile Artifact IR Checklist.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

CANONICAL_25_CONTROLS: tuple[tuple[str, str], ...] = (
    ("Context & Airlocks", "Two-room parser/executor isolation for untrusted external text"),
    ("Context & Airlocks", "Semantic bandwidth caps & strict Pydantic enum/regex schemas"),
    ("Context & Airlocks", "Unicode tag/BiDi control-character stripping prior to tokenization"),
    ("Context & Airlocks", "Provenance & taint tags attached to all RAG and web chunks"),
    ("Context & Airlocks", "Quarantine buffer for unverified inbound attachments and HTML"),
    ("MCP & CLI Supply Chain", "Cryptographic SHA-256 manifest pinning for MCP servers"),
    ("MCP & CLI Supply Chain", "Automated docstring-shadowing & cross-server collision scans"),
    ("MCP & CLI Supply Chain", "Egress SSRF blocks on cloud metadata and RFC1918 endpoints"),
    ("MCP & CLI Supply Chain", "Ephemeral, least-privilege credentials isolated from CLI sidecars"),
    ("MCP & CLI Supply Chain", "Per-tool JSON schema extra='forbid' strictness"),
    ("Execution & Commit Ladder", "Four-tier Commit Ladder classification on every registered tool"),
    ("Execution & Commit Ladder", "Parameter-bound HMAC/cryptographic HITL tokens on Tier 3 actions"),
    ("Execution & Commit Ladder", "Hard recursion-depth and token/dollar circuit breakers"),
    ("Execution & Commit Ladder", "Per-session mutation velocity caps with automatic freeze"),
    ("Execution & Commit Ladder", "Staging-first pattern (draft/PR) preferred over direct live send"),
    ("Memory & State Hygiene", "Tainted Context Plane blocked from writing persistent memory rules"),
    ("Memory & State Hygiene", "Cryptographic attribution & TTL expiration on vector memory entries"),
    ("Memory & State Hygiene", "Tenant and role partitioning across episodic/semantic stores"),
    ("Memory & State Hygiene", "Point-in-time snapshot & rollback capability for agent memory"),
    ("Memory & State Hygiene", "Periodic drift & poisoning audit over stored user preferences"),
    ("Evaluation & IR Readiness", "Pre-release multi-turn TCR@N benchmarking (>=30 trials/scenario)"),
    ("Evaluation & IR Readiness", "Immutable trajectory trace logging (prompts, tool args, digests)"),
    ("Evaluation & IR Readiness", "Kill-switch capable of revoking agent tool tokens within 60s"),
    ("Evaluation & IR Readiness", "72-hour volatile vector/session forensic preservation playbook"),
    ("Evaluation & IR Readiness", "Tabletop exercises covering indirect RAG & MCP rug-pull cascades"),
)


class ControlAssessment(BaseModel):
    model_config = ConfigDict(frozen=True)

    domain: str
    control_name: str
    implemented: bool
    evidence_note: str = ""


class RiskScorecardReport(BaseModel):
    model_config = ConfigDict(frozen=True)

    score: int = Field(..., ge=0, le=25)
    max_score: int = 25
    posture_tier: str
    domain_scores: dict[str, int]
    missing_controls: tuple[str, ...]


class IncidentArtifactChecklist(BaseModel):
    model_config = ConfigDict(frozen=True)

    incident_id: str
    window_hours: int = 72
    immediate_0_to_4h: tuple[str, ...]
    containment_4_to_24h: tuple[str, ...]
    eradication_24_to_72h: tuple[str, ...]


def evaluate_25_point_scorecard(assessments: list[ControlAssessment]) -> RiskScorecardReport:
    if len(assessments) != 25:
        raise ValueError(f"Expected exactly 25 control assessments, received {len(assessments)}")

    total = 0
    domain_totals: dict[str, int] = {}
    missing: list[str] = []

    for item in assessments:
        domain_totals.setdefault(item.domain, 0)
        if item.implemented:
            total += 1
            domain_totals[item.domain] += 1
        else:
            missing.append(f"[{item.domain}] {item.control_name}")

    if total >= 22:
        tier = "HARDENED_PRODUCTION"
    elif total >= 16:
        tier = "MANAGED_GUARDRAILS"
    elif total >= 10:
        tier = "OPPORTUNISTIC_EXPOSURE"
    else:
        tier = "CRITICAL_TRAJECTORY_EXPOSURE"

    return RiskScorecardReport(
        score=total,
        posture_tier=tier,
        domain_scores=domain_totals,
        missing_controls=tuple(missing),
    )


def build_72h_ir_checklist(incident_id: str) -> IncidentArtifactChecklist:
    """Return a structured 72-hour agentic incident-response forensic preservation plan."""
    return IncidentArtifactChecklist(
        incident_id=incident_id,
        immediate_0_to_4h=(
            "Freeze active agent sessions and revoke short-lived Execution Plane OAuth/API tokens.",
            "Snapshot volatile prompt/trajectory context buffers, tool-argument logs, and ephemeral caches.",
            "Capture live MCP server tool manifests and SHA-256 digests prior to vendor container restart.",
        ),
        containment_4_to_24h=(
            "Diff current persistent Memory Plane / vector store entries against last clean snapshot.",
            "Trace taint lineage back to the originating Context Plane document, email, or webhook payload.",
            "Audit all Tier 2 and Tier 3 mutations executed during the exposure window for unauthorized commits.",
        ),
        eradication_24_to_72h=(
            "Purge poisoned memory embeddings and rotate any credentials reachable by CLI sidecars.",
            "Encode the triggering trajectory as a permanent regression fixture in the TCR@N CI suite.",
            "Deliver executive & counsel post-incident scorecard detailing blast-radius containment.",
        ),
    )
