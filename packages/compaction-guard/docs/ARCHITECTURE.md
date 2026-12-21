# TrajectoryGate CompactionGuard (`v1.0.1` GA) — Three-Plane Airlock Architecture

## Architectural Overview

Long-horizon AI agents inevitably compact or summarize their conversation windows. When security rules live exclusively inside prompts, summarization introduces **constraint loss**—turning compliant agents into confused deputies.

CompactionGuard decouples security enforcement from the LLM context window across three isolated process planes:

```text
+-------------------------------------------------------------------------+
| PLANE 1: Untrusted Agent Worker (network_mode: none, zero secrets)      |
|  - Runs LLM loop & guarded_generate_content_stream()                    |
|  - Cannot read HMAC root keys or execute host tools directly            |
+-----------------------------------+-------------------------------------+
                                    | Unix Socket: policy.sock (0600, <=64KiB)
                                    v
+-------------------------------------------------------------------------+
| PLANE 2: Policy, Compaction & Semantic Sidecar (compaction-sidecar)     |
|  - Holds HMAC signing keys & immutable PolicyPin                        |
|  - Runs O(1) IncrementalTaintCache & CompactionWindowAuditor            |
|  - Enforces canonical tier floor & policy-bound CapabilityBundle chains |
|  - Runs fail-closed OutOfBandSemanticVerifier (SSRF/Unicode parity)     |
|  - Enforces single-use k-of-n SoD CISO Tier-3 quorum tokens             |
|  - Appends to fsync HashChainedAuditLog (+ torn-tail crash recovery)    |
|  - Emits live OpenTelemetry spans & mints single-use DispatchLease      |
+-----------------------------------+-------------------------------------+
                                    | DispatchLease token (15s TTL)
                                    | Unix Socket: control.sock (0600, <=64KiB)
                                    v
+-------------------------------------------------------------------------+
| PLANE 3: Sandboxed Tool Executor (compaction-executor, seccomp-bpf)     |
|  - Verifies DispatchLease HMAC & nanosecond expiry                      |
|  - Verifies SHA-256(canonical_json(args)) == lease.args_sha256          |
|  - Atomically burns lease.nonce with replay-safe expiry pruning         |
|  - Scrubs environment secrets, executes allowlisted handler & audits    |
+-----------------------------------+-------------------------------------+
                                    | Periodic WORM Checkpoints (TLS-only)
                                    v
+-------------------------------------------------------------------------+
| WORM Forensic Vault: AWS S3 Object-Lock (COMPLIANCE) + AWS KMS CMK      |
+-------------------------------------------------------------------------+
```

## Key Cryptographic & Operational Invariants

1. **Deterministic Canonical Serialization:** All policy pins, capability bundles, execution leases, and ledger entries are serialized with sorted UTF-8 keys, finite-number enforcement (`allow_nan=False`), and zero insignificant whitespace prior to SHA-256 or HMAC-SHA256 hashing.
2. **Policy-Bound Chained Sub-Agent Capability Attenuation:** Root capability MAC `M_0 = HMAC(K_root, C_0)` binds `policy_hash`. Each child capability derives its signing key `K_i = M_{i-1}` and enforces monotonic narrowing `C_i <= C_{i-1}` across tools, normalized path prefixes, finite spend ceilings, tiers, and expiration timestamps across every hop.
3. **`O(1)` Incremental Taint Tracking & Post-Compaction Auditing (`compaction.py`):** `IncrementalTaintCache` eagerly indexes untrusted URLs, domains, structured identifiers, and directive phrases with retroactive de-tainting on trusted ingestion. `CompactionWindowAuditor` strips leaked indicators from authoritative summary sections (`Goals`, `Constraints`, `Next Steps`) and deterministically restores any dropped `PolicyPin` clauses.
4. **Single-Use Argument-Bound Dispatch Leases & CISO Quorum Tokens:** Both `DispatchLease` and `CisoApprovalConsole` tokens bind exact `(tool_name, args_sha256, nonce, expires_at_ns)` under HMAC-SHA256 and burn nonces atomically on first successful verification.
5. **Crash-Durable Forensics, Terminal Hygiene & Operational SOPs:** `HashChainedAuditLog(..., recover_existing=True)` atomically repairs power-loss torn trailing partial lines via `os.ftruncate` + `os.fsync` while continuing to fail closed on any committed-row tampering. All human-readable CLI output passes through `sanitize_terminal_text()` (neutralizing ANSI `OSC-52`, CSI, BiDi, and Unicode Tag escapes). See [`docs/INCIDENT_RESPONSE_RUNBOOK.md`](INCIDENT_RESPONSE_RUNBOOK.md) for offline WORM S3 forensics and break-glass KMS procedures, and [`action.yml`](../action.yml) for CI enforcement (`compaction-triage doctor` / `compaction-triage bench`).
