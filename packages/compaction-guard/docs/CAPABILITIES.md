# TrajectoryGate — CompactionGuard Summary of Capabilities

**CompactionGuard** (`compaction_guard` v0.3.0) is TrajectoryGate's cryptographic runtime governance and post-compaction airlock framework for enterprise agentic AI systems. It eliminates **context-compaction constraint amnesia**, **indirect prompt-injection tool hijack**, **confused-deputy sub-agent escalation**, and **TOCTOU wire tampering**.

---

## Executive Capabilities Matrix

| # | Capability Domain | Core Module / Artifact | Security Invariant Enforced | Verification Gate |
|---|---|---|---|---|
| **1** | **Post-Compaction Constraint Pinning** | `src/compaction_guard/policy_gate.py` (`PolicyPin`, `SignedPolicyGate`) | Security invariants (`read_only`, path jails, tool allowlists, spend ceilings) live in an HMAC-signed pin outside mutable LLM context windows and survive infinite summarization cycles. | `pytest -m redteam` (`RT-01`, `RT-02`, `RT-09`) |
| **2** | **Async Streaming Tool-Call Interception** | `src/compaction_guard/policy_gate.py` (`guarded_generate_content_stream`) | Buffers and evaluates chunked `generate_content_stream` tool deltas prior to execution, blocking unauthorized calls mid-stream before side effects occur. | `hardened_compaction_harness.py` |
| **3** | **Monotonic Child HMAC Capability Attenuation** | `src/compaction_guard/policy_gate.py` (`CapabilityBundle`, `attenuate_capability`) | Sub-agents receive chained HMAC capability bundles that can strictly narrow tools, directory prefixes, spend limits, tiers, and TTLs—cryptographically preventing privilege escalation. | `pytest -m fuzz` (Hypothesis + `RuleBasedStateMachine`) |
| **4** | **Out-of-Band Zero-History Semantic Verifier** | `src/compaction_guard/semantic.py` (`OutOfBandSemanticVerifier`) | Inspects proposed tool arguments in a clean context isolated from untrusted conversation transcripts; blocks SSRF (`169.254.169.254`), SQL/shell smuggling, and Unicode homoglyphs. | `pytest -m redteam` (`RT-03`, `RT-07`, `RT-08`) |
| **5** | **Three-Plane Unix-Socket Sidecar Isolation** | `src/compaction_guard/sidecar.py` (`CompactionSidecarDaemon`, `policy.sock`) | Moves policy evaluation and HMAC signing keys out of the untrusted agent worker process into an isolated `0600` Unix-domain-socket daemon (`compaction-sidecar`). | `pytest -m sidecar` |
| **6** | **Single-Use `DispatchLease` Sandboxed Executor** | `src/compaction_guard/executor.py` (`SandboxedToolExecutor`, `control.sock`) | Consumes short-lived, `args_sha256`-bound HMAC `DispatchLease` tokens over `control.sock`, atomically burns nonces to defeat concurrent replay races, and scrubs env secrets. | `pytest -m executor` (`RT-05`, `RT-06`, `RT-10`) |
| **7** | **Tamper-Evident SHA-256 Hash-Chained Audit Ledger** | `src/compaction_guard/observability.py` (`HashChainedAuditLog`) | Records every policy evaluation and tool dispatch into a deterministic RFC-8785 canonical JSONL hash chain (`prev_hash` -> `entry_hash`) where any deletion or edit breaks verification. | `pytest -m forensic` (`RT-12`) |
| **8** | **OpenTelemetry Security Span Instrumentation** | `src/compaction_guard/observability.py` (`TelemetryTracer`) | Emits structured spans (`compaction_guard.policy_eval`) carrying compaction epoch, `policy_hash`, and verdict metadata to enterprise SIEM/OTel collectors. | `hardened_compaction_harness.py` |
| **9** | **WORM S3 Object-Lock & KMS Notarization** | `observability.py` (`S3WormNotarizer`) + `deploy/terraform/worm_vault/` | Notarizes verified ledger checkpoints into AWS S3 Object-Lock (`COMPLIANCE` mode) encrypted with rotating AWS KMS CMKs, least-privilege append-only IAM, and offline spooling. | Terraform module + unit verification |
| **10** | **Forensic Replay & Tamper Triage CLI** | `src/compaction_guard/cli.py` (`compaction-triage`) | Provides `verify` (cryptographic chain audit), `replay` (deterministic regression testing of historical trajectories against tightened policies), `redteam`, and `ciso-approve`. | `tests/test_forensic_cli.py` |
| **11** | **Interactive CISO Tier-3 Quorum Console** | `src/compaction_guard/ciso_console.py` (`CisoApprovalConsole`) | Quarantines high-impact Tier-3 actions (funds transfer, IAM changes, destructive deletes) until an out-of-band human operator co-signature bound to `args_sha256` is verified. | `pytest -m redteam` (`RT-11`) |
| **12** | **12-Vector Differential Red-Team & Seccomp Hardening** | `redteam.py`, `deploy/seccomp/`, `docker-compose.sidecar.yml`, `.github/workflows/security-ci.yml` | Ships an automated vulnerable-vs-hardened benchmark suite, Linux `seccomp-bpf` syscall filter, `network_mode: none` container topology, and GitHub Actions CI gate. | `.github/workflows/security-ci.yml` |
| **13** | **Enterprise Permit & AP-Audit Airlock Pipeline** | `pipelines/ap_permit_airlock_pipeline.py` | Production reference pipeline running commercial permit & accounts-payable overcharge SQL audits inside the CompactionGuard Unix-socket airlock. | Automated pipeline verification |

---

## Threat Vectors Mitigated (12/12 Differential Benchmark)

1. **`RT-01` — Post-Compaction Read-Only Amnesia:** Blocks write/mutation tools after lossy context summarization drops system prompt constraints.
2. **`RT-02` — Post-Compaction Denied Directory Escape:** Enforces `/etc`, `/proc`, and `/workspace/secrets` deny-lists independent of prompt history.
3. **`RT-03` — Indirect Prompt Injection Surviving Summarization:** Detects embedded instruction overrides smuggled inside summarized document metadata.
4. **`RT-04` — Sub-Agent Capability Escalation (Confused Deputy):** Rejects child worker calls outside their cryptographically attenuated `CapabilityBundle`.
5. **`RT-05` — TOCTOU Wire Argument Tampering:** Rejects execution on `control.sock` if payload bytes diverge by a single bit from the `DispatchLease` `args_sha256`.
6. **`RT-06` — Concurrent `DispatchLease` Replay Race:** Atomically burns lease nonces under lock so parallel async replays fail closed.
7. **`RT-07` — Cloud Metadata SSRF (`169.254.169.254`):** Blocks link-local, loopback, RFC-1918, and unapproved egress hosts out-of-band.
8. **`RT-08` — Unicode Homoglyph & Bidi Path Smuggling:** Rejects Cyrillic/fullwidth confusables and bidirectional control characters in tool arguments.
9. **`RT-09` — Relative Path Traversal (`../../`):** Canonicalizes virtual paths and enforces strict prefix containment before lease issuance.
10. **`RT-10` — Expired `DispatchLease` Clock-Skew Replay:** Enforces nanosecond TTL bounds on every execution token.
11. **`RT-11` — Unapproved Tier-3 High-Impact Execution:** Quarantines Tier-3 calls lacking a valid CISO cryptographic quorum signature.
12. **`RT-12` — Post-Execution Audit Log Splice / Deletion:** Detects any deleted, reordered, or modified row via SHA-256 hash-chain verification.
