"""TrajectoryGate CompactionGuard Security Framework (v1.0.1 GA)."""

from ._version import __version__
from .ciso_console import CisoApprovalConsole, QuarantinedAction, Tier3QuarantineQueue
from .compaction import (
    CompactionDiffReport,
    CompactionWindowAuditor,
    IncrementalTaintCache,
    TaintCacheStats,
    extract_security_indicators,
    run_compaction_benchmark,
)
from .executor import ExecutorClient, SandboxedToolExecutor
from .observability import (
    AuditEntry,
    HashChainedAuditLog,
    S3WormNotarizer,
    SpanRecord,
    TelemetryTracer,
    sanitize_terminal_text,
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
    "AuditEntry",
    "CapabilityBundle",
    "CisoApprovalConsole",
    "CompactionDiffReport",
    "CompactionSidecarDaemon",
    "CompactionWindowAuditor",
    "DispatchLease",
    "ExecutorClient",
    "GateDecision",
    "HashChainedAuditLog",
    "IncrementalTaintCache",
    "OutOfBandSemanticVerifier",
    "PolicyPin",
    "QuarantinedAction",
    "RedTeamCaseResult",
    "S3WormNotarizer",
    "SandboxedToolExecutor",
    "SemanticVerdict",
    "SidecarClient",
    "SignedPolicyGate",
    "SpanRecord",
    "TaintCacheStats",
    "TelemetryTracer",
    "Tier3QuarantineQueue",
    "__version__",
    "attenuate_capability",
    "canonical_json",
    "extract_security_indicators",
    "guarded_generate_content_stream",
    "normalize_virtual_path",
    "run_compaction_benchmark",
    "run_differential_redteam_suite",
    "sanitize_terminal_text",
    "verify_capability_lineage",
]
