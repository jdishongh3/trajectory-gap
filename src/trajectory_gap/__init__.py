"""
trajectory_gap (v0.4.0): Open-Core Enterprise Agentic AI Security Reference Engine (TrajectoryGate).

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
from trajectory_gap.http_mcp_proxy import (
    EdgeProxyHTTPServer,
    EdgeTraceRecord,
    MCPHttpEdgeGateway,
    create_http_mcp_proxy_server,
    introspect_http_mcp_server,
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
from trajectory_gap.passkey_auth import (
    PasskeyCredentialRecord,
    PasskeyRegistry,
    PasskeyVerificationResult,
    WebAuthnAssertionPayload,
    build_webauthn_assertion,
    compute_commit_challenge,
    p256_public_key_from_private,
    p256_verify,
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
    "EdgeProxyHTTPServer",
    "EdgeTraceRecord",
    "ForensicIncidentBundle",
    "IncidentArtifactChecklist",
    "LiveIntrospectionResult",
    "MCPHttpEdgeGateway",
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
    "PasskeyCredentialRecord",
    "PasskeyRegistry",
    "PasskeyVerificationResult",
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
    "WebAuthnAssertionPayload",
    "audit_tool_descriptor",
    "build_72h_ir_checklist",
    "build_mcp_lock",
    "build_webauthn_assertion",
    "compute_commit_challenge",
    "compute_manifest_digest",
    "compute_parameter_digest",
    "create_http_mcp_proxy_server",
    "evaluate_25_point_scorecard",
    "evaluate_tcr_at_n",
    "introspect_http_mcp_server",
    "introspect_stdio_mcp_server",
    "p256_public_key_from_private",
    "p256_verify",
    "sanitize_untrusted_scalar",
    "verify_mcp_lock",
    "wilson_confidence_interval",
]

__version__ = "0.4.0"
