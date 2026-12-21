"""TrajectoryGate CompactionGuard Security Framework (v1.0.0 GA)."""

from ._version import __version__
from .ciso_console import CisoApprovalConsole, QuarantinedAction, Tier3QuarantineQueue
from .executor import ExecutorClient, SandboxedToolExecutor
from .observability import (
    AuditEntry,
    HashChainedAuditLog,
    S3WormNotarizer,
    SpanRecord,
    TelemetryTracer,
)
from .policy_gate import (
    CapabilityBundle,
    GateDecision,
    PolicyPin,
    SignedPolicyGate,
    attenuate_capability,
    canonical_json,
    guarded_generate_content_stream,
    normalize_virtual_path,
    verify_capability_lineage,
)
from .redteam import RedTeamCaseResult, run_differential_redteam_suite
from .semantic import OutOfBandSemanticVerifier, SemanticVerdict
from .sidecar import CompactionSidecarDaemon, DispatchLease, SidecarClient

__all__ = [
    "__version__",
    "PolicyPin",
    "CapabilityBundle",
    "GateDecision",
    "SignedPolicyGate",
    "attenuate_capability",
    "canonical_json",
    "guarded_generate_content_stream",
    "normalize_virtual_path",
    "verify_capability_lineage",
    "AuditEntry",
    "HashChainedAuditLog",
    "S3WormNotarizer",
    "SpanRecord",
    "TelemetryTracer",
    "OutOfBandSemanticVerifier",
    "SemanticVerdict",
    "CompactionSidecarDaemon",
    "DispatchLease",
    "SidecarClient",
    "ExecutorClient",
    "SandboxedToolExecutor",
    "CisoApprovalConsole",
    "QuarantinedAction",
    "Tier3QuarantineQueue",
    "RedTeamCaseResult",
    "run_differential_redteam_suite",
]
