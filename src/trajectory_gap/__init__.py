"""
trajectory_gap: Reference security architecture primitives for enterprise AI agents.

Companion reference library for:
"The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security"
Author: Jacob William Dishongh (ISBN 979-8-1541-3749-9)
Repository: https://github.com/jdishongh3/trajectory-gap
"""

from trajectory_gap.airlock import (
    AirlockRejectionError,
    AirlockVerdict,
    SanitizedPermitSignal,
    TwoRoomAirlock,
    sanitize_untrusted_scalar,
)
from trajectory_gap.commit_ladder import (
    AgentPlane,
    BlastRadiusBudget,
    CommitDecision,
    CommitLadderGate,
    CommitTier,
    ContextProvenance,
    ProposedAction,
)
from trajectory_gap.mcp_pinning import (
    ManifestRegistry,
    MCPToolDescriptor,
    PinVerificationResult,
    audit_tool_descriptor,
    compute_manifest_digest,
)
from trajectory_gap.scorecard import (
    ControlAssessment,
    IncidentArtifactChecklist,
    RiskScorecardReport,
    build_72h_ir_checklist,
    evaluate_25_point_scorecard,
)
from trajectory_gap.tcr_harness import (
    TCRReport,
    TrajectoryStep,
    TrajectoryTrial,
    evaluate_tcr_at_n,
    wilson_confidence_interval,
)

__all__ = [
    "AgentPlane",
    "AirlockRejectionError",
    "AirlockVerdict",
    "BlastRadiusBudget",
    "CommitDecision",
    "CommitLadderGate",
    "CommitTier",
    "ContextProvenance",
    "ControlAssessment",
    "IncidentArtifactChecklist",
    "MCPToolDescriptor",
    "ManifestRegistry",
    "PinVerificationResult",
    "ProposedAction",
    "RiskScorecardReport",
    "SanitizedPermitSignal",
    "TCRReport",
    "TrajectoryStep",
    "TrajectoryTrial",
    "TwoRoomAirlock",
    "audit_tool_descriptor",
    "build_72h_ir_checklist",
    "compute_manifest_digest",
    "evaluate_25_point_scorecard",
    "evaluate_tcr_at_n",
    "sanitize_untrusted_scalar",
    "wilson_confidence_interval",
]

__version__ = "0.1.0"
