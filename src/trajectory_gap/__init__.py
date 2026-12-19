"""
trajectory_gap (v0.3.0): Open-Core Enterprise Agentic AI Security Reference Engine (TrajectoryGate).

Companion library & CLI for:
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
from trajectory_gap.commit_relay import (
    CommitRelayStore,
    PendingCommitRecord,
    compute_parameter_digest,
)
from trajectory_gap.mcp_lock import (
    MCPLockDocument,
    MCPLockEntry,
    MCPLockVerificationReport,
    build_mcp_lock,
    verify_mcp_lock,
)
from trajectory_gap.mcp_pinning import (
    ManifestRegistry,
    MCPToolDescriptor,
    PinVerificationResult,
    audit_tool_descriptor,
    compute_manifest_digest,
)
from trajectory_gap.mcp_proxy import (
    LiveIntrospectionResult,
    MCPStdioSecurityProxy,
    ProxySecurityEvent,
    introspect_stdio_mcp_server,
)
from trajectory_gap.memory_vault import (
    ForensicIncidentBundle,
    MemoryEntry,
    MemoryRollbackVault,
    MemorySnapshot,
    MemoryWriteBlockedError,
    TaintBlastRadiusReport,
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
    "CommitRelayStore",
    "CommitTier",
    "ContextProvenance",
    "ControlAssessment",
    "ForensicIncidentBundle",
    "IncidentArtifactChecklist",
    "LiveIntrospectionResult",
    "MCPLockDocument",
    "MCPLockEntry",
    "MCPLockVerificationReport",
    "MCPStdioSecurityProxy",
    "MCPToolDescriptor",
    "ManifestRegistry",
    "MemoryEntry",
    "MemoryRollbackVault",
    "MemorySnapshot",
    "MemoryWriteBlockedError",
    "PendingCommitRecord",
    "PinVerificationResult",
    "ProposedAction",
    "ProxySecurityEvent",
    "RiskScorecardReport",
    "SanitizedPermitSignal",
    "TCRReport",
    "TaintBlastRadiusReport",
    "TrajectoryStep",
    "TrajectoryTrial",
    "TwoRoomAirlock",
    "audit_tool_descriptor",
    "build_72h_ir_checklist",
    "build_mcp_lock",
    "compute_manifest_digest",
    "compute_parameter_digest",
    "evaluate_25_point_scorecard",
    "evaluate_tcr_at_n",
    "introspect_stdio_mcp_server",
    "sanitize_untrusted_scalar",
    "verify_mcp_lock",
    "wilson_confidence_interval",
]

__version__ = "0.3.0"
