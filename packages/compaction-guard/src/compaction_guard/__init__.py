"""TrajectoryGate CompactionGuard Security Framework."""

__version__ = "0.3.0"

from .policy_gate import (
    PolicyPin,
    CapabilityBundle,
    SignedPolicyGate,
    attenuate_capability,
    canonical_json,
    guarded_generate_content_stream,
)
from .observability import (
    AuditEntry,
    HashChainedAuditLog,
    S3WormNotarizer,
    TelemetryTracer,
)
from .semantic import OutOfBandSemanticVerifier, SemanticVerdict
from .sidecar import CompactionSidecarDaemon, DispatchLease, SidecarClient
from .executor import ExecutorClient, SandboxedToolExecutor
from .ciso_console import CisoApprovalConsole, Tier3QuarantineQueue

__all__ = [
    "__version__",
    "PolicyPin",
    "CapabilityBundle",
    "SignedPolicyGate",
    "attenuate_capability",
    "canonical_json",
    "guarded_generate_content_stream",
    "AuditEntry",
    "HashChainedAuditLog",
    "S3WormNotarizer",
    "TelemetryTracer",
    "OutOfBandSemanticVerifier",
    "SemanticVerdict",
    "CompactionSidecarDaemon",
    "DispatchLease",
    "SidecarClient",
    "ExecutorClient",
    "SandboxedToolExecutor",
    "CisoApprovalConsole",
    "Tier3QuarantineQueue",
]
