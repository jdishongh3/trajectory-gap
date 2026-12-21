# TrajectoryGate CompactionGuard (`v1.0.0` GA) — Three-Plane Airlock Architecture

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
| PLANE 2: Policy & Semantic Sidecar Daemon (compaction-sidecar)          |
|  - Holds HMAC signing keys & immutable PolicyPin                        |
|  - Enforces canonical tier floor & policy-bound CapabilityBundle chains |
|  - Runs fail-closed OutOfBandSemanticVerifier (SSRF/Unicode parity)     |
|  - Enforces single-use k-of-n SoD CISO Tier-3 quorum tokens             |
|  - Appends to thread-safe fsync HashChainedAuditLog + live OTel spans   |
|  - Mints single-use, args_sha256-bound DispatchLease (15s TTL)          |
+-----------------------------------+-------------------------------------+
                                    | DispatchLease token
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

## Key Cryptographic Protocols

1. **Deterministic Canonical Serialization:** All policy pins, capability bundles, execution leases, and ledger entries are serialized with sorted UTF-8 keys, finite-number enforcement (`allow_nan=False`), and zero insignificant whitespace prior to SHA-256 or HMAC-SHA256 hashing.
2. **Policy-Bound Chained Sub-Agent Capability Attenuation:** Root capability MAC $M_0 = \text{HMAC}(K_{\text{root}}, C_0)$ binds `policy_hash`. Each child capability derives its signing key $K_i = M_{i-1}$ and enforces $C_i \subseteq C_{i-1}$ across tools, normalized path prefixes, finite spend ceilings, tiers, and expiration timestamps across every hop.
3. **Single-Use Argument-Bound Dispatch Leases & CISO Quorum Tokens:** Both `DispatchLease` and `CisoApprovalConsole` tokens bind exact `(tool_name, args_sha256, nonce, expires_at_ns)` under HMAC-SHA256 and burn nonces atomically on first successful verification.
