# TrajectoryGate CompactionGuard — Three-Plane Airlock Architecture

## Architectural Overview

Long-horizon AI agents inevitably compact or summarize their conversation windows. When security rules live exclusively inside prompts, summarization introduces **constraint loss**—turning compliant agents into confused deputies.

CompactionGuard decouples security enforcement from the LLM context window across three isolated process planes:

```text
+-------------------------------------------------------------------------+
| PLANE 1: Untrusted Agent Worker (network_mode: none, zero secrets)      |
|  - Runs LLM loop & guarded_generate_content_stream()                    |
|  - Cannot read HMAC root keys or execute host tools directly            |
+-----------------------------------+-------------------------------------+
                                    | Unix Socket: policy.sock (0600)
                                    v
+-------------------------------------------------------------------------+
| PLANE 2: Policy & Semantic Sidecar Daemon (compaction-sidecar)          |
|  - Holds HMAC signing keys & immutable PolicyPin                        |
|  - Verifies CapabilityBundle monotonic attenuation chains               |
|  - Runs zero-history OutOfBandSemanticVerifier & CISO Tier-3 checks     |
|  - Appends to HashChainedAuditLog + emits OpenTelemetry spans           |
|  - Mints single-use, args_sha256-bound DispatchLease (15s TTL)          |
+-----------------------------------+-------------------------------------+
                                    | DispatchLease token
                                    | Unix Socket: control.sock (0600)
                                    v
+-------------------------------------------------------------------------+
| PLANE 3: Sandboxed Tool Executor (seccomp-bpf, scrubbed env)            |
|  - Verifies DispatchLease HMAC & nanosecond expiry                      |
|  - Verifies SHA-256(canonical_json(args)) == lease.args_sha256          |
|  - Atomically burns lease.nonce to defeat TOCTOU & replay races         |
|  - Executes allowlisted handler and logs completion                     |
+-----------------------------------+-------------------------------------+
                                    | Periodic WORM Checkpoints
                                    v
+-------------------------------------------------------------------------+
| WORM Forensic Vault: AWS S3 Object-Lock (COMPLIANCE) + AWS KMS CMK      |
+-------------------------------------------------------------------------+
```

## Key Cryptographic Protocols

1. **Deterministic Canonical Serialization:** All policy pins, capability bundles, execution leases, and ledger entries are serialized with sorted UTF-8 keys and zero insignificant whitespace prior to SHA-256 or HMAC-SHA256 hashing.
2. **Chained Sub-Agent Capability Attenuation:** Root capability MAC $M_0 = \text{HMAC}(K_{\text{root}}, C_0)$. Each child capability derives its signing key $K_i = M_{i-1}$ and enforces $C_i \subseteq C_{i-1}$ across tools, path prefixes, spend ceilings, tiers, and expiration timestamps.
3. **Single-Use Argument-Bound Dispatch Leases:** A `DispatchLease` binds `(lease_id, tool_name, args_sha256, policy_hash, nonce, expires_at_ns)` under a shared sidecar-executor secret unavailable to Plane 1.
