"""
trajectory_gap (v0.7.0): Open-Core Enterprise Agentic AI Security Reference Engine (TrajectoryGate).

Companion library & CLI for:
"The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security"
Author: Jacob William Dishongh (ISBN 979-8-1541-3749-9)
Repository: https://github.com/jdishongh3/trajectory-gap
"""

from trajectory_gap.adapters import (
    AirlockValidationError,
    CommitApprovalRequiredError,
    GuardExecutionResult,
    PolicyDeniedError,
    TrajectoryGuard,
    TrajectorySecurityError,
)
from trajectory_gap.airlock import (
    AirlockRejectionError,
    AirlockVerdict,
    SanitizedPermitSignal,
    TwoRoomAirlock,
    sanitize_untrusted_scalar,
)
from trajectory_gap.audit_ledger import (
    AuditLedgerEvent,
    SQLiteAuditLedger,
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
    ApprovalSignature,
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
    extract_p256_from_attestation_object,
    extract_p256_from_cose_key,
    p256_public_key_from_private,
    p256_verify,
)
from trajectory_gap.policy_engine import (
    ParameterPredicate,
    PolicyBundle,
    PolicyEngine,
    PolicyEvaluationResult,
    PolicyRule,
    compute_policy_digest,
)
from trajectory_gap.sarif_exporter import (
    build_mcp_lock_sarif,
    write_mcp_lock_sarif,
)
from trajectory_gap.scorecard import (
    ControlAssessment,
    IncidentArtifactChecklist,
    RiskScorecardReport,
    build_72h_ir_checklist,
    evaluate_25_point_scorecard,
)
from trajectory_gap.siem_exporter import (
    build_otlp_trace_payload,
    export_events_cef,
    export_events_jsonl,
    format_event_cef,
)
from trajectory_gap.tcr_harness import (
    TCRReport,
    TrajectoryStep,
    TrajectoryTrial,
    evaluate_tcr_at_n,
    wilson_confidence_interval,
)
from trajectory_gap.webhook_dispatcher import (
    OutOfBandWebhookDispatcher,
    WebhookDispatchResult,
    build_generic_webhook_payload,
    build_pagerduty_event_v2_payload,
    build_slack_block_kit_payload,
    sign_webhook_payload,
    verify_webhook_signature,
)

__all__ = [
    "AgentPlane",
    "AirlockRejectionError",
    "AirlockValidationError",
    "AirlockVerdict",
    "ApprovalSignature",
    "AuditLedgerEvent",
    "BlastRadiusBudget",
    "CommitApprovalRequiredError",
    "CommitDecision",
    "CommitLadderGate",
    "CommitRelayStore",
    "CommitTier",
    "ContextProvenance",
    "ControlAssessment",
    "EdgeProxyHTTPServer",
    "EdgeTraceRecord",
    "ForensicIncidentBundle",
    "GuardExecutionResult",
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
    "OutOfBandWebhookDispatcher",
    "ParameterPredicate",
    "PasskeyCredentialRecord",
    "PasskeyRegistry",
    "PasskeyVerificationResult",
    "PendingCommitRecord",
    "PinVerificationResult",
    "PolicyBundle",
    "PolicyDeniedError",
    "PolicyEngine",
    "PolicyEvaluationResult",
    "PolicyRule",
    "ProposedAction",
    "ProxySecurityEvent",
    "RiskScorecardReport",
    "SQLiteAuditLedger",
    "SanitizedPermitSignal",
    "TCRReport",
    "TaintBlastRadiusReport",
    "TrajectoryGuard",
    "TrajectorySecurityError",
    "TrajectoryStep",
    "TrajectoryTrial",
    "TwoRoomAirlock",
    "WebAuthnAssertionPayload",
    "WebhookDispatchResult",
    "audit_tool_descriptor",
    "build_72h_ir_checklist",
    "build_generic_webhook_payload",
    "build_mcp_lock",
    "build_mcp_lock_sarif",
    "build_otlp_trace_payload",
    "build_pagerduty_event_v2_payload",
    "build_slack_block_kit_payload",
    "build_webauthn_assertion",
    "compute_commit_challenge",
    "compute_manifest_digest",
    "compute_parameter_digest",
    "compute_policy_digest",
    "create_http_mcp_proxy_server",
    "evaluate_25_point_scorecard",
    "evaluate_tcr_at_n",
    "export_events_cef",
    "export_events_jsonl",
    "extract_p256_from_attestation_object",
    "extract_p256_from_cose_key",
    "format_event_cef",
    "introspect_http_mcp_server",
    "introspect_stdio_mcp_server",
    "p256_public_key_from_private",
    "p256_verify",
    "sanitize_untrusted_scalar",
    "sign_webhook_payload",
    "verify_mcp_lock",
    "verify_webhook_signature",
    "wilson_confidence_interval",
    "write_mcp_lock_sarif",
]

__version__ = "0.7.0"
