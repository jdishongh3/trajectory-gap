# TrajectoryGate — CompactionGuard Summary of Capabilities (`v1.0.0` GA)

**CompactionGuard** (`compaction_guard` v1.0.0 GA) is TrajectoryGate's cryptographic runtime governance and post-compaction airlock framework for enterprise agentic AI systems. It eliminates **context-compaction constraint amnesia**, **indirect prompt-injection tool hijack**, **confused-deputy sub-agent escalation**, **tier-downgrade spoofing**, **obfuscated SSRF**, **Tier-3 token replay**, and **TOCTOU wire tampering**.

---

## Executive Capabilities Matrix

| # | Capability Domain | Core Module / Artifact | Security Invariant Enforced | Verification Gate |
|---|---|---|---|---|
| **1** | **Post-Compaction Constraint Pinning** | `src/compaction_guard/policy_gate.py` (`PolicyPin`, `SignedPolicyGate`) | Security invariants (`read_only`, canonical tier floor, recursive multi-key path jails, tool allowlists, finite spend ceilings) live in an HMAC-signed pin outside mutable LLM context windows and survive infinite summarization cycles. | `pytest -m redteam` (`RT-01`, `RT-02`, `RT-09`, `RT-13`, `RT-16`) |
| **2** | **Async Streaming Tool-Call Interception** | `src/compaction_guard/policy_gate.py` (`guarded_generate_content_stream`) | Buffers and evaluates chunked `generate_content_stream` tool deltas pre-dispatch; fails closed on unauthorized calls, malformed JSON, mid-stream tool-name switching, or unterminated deltas. | `hardened_compaction_harness.py` + unit tests |
| **3** | **Monotonic Child HMAC Capability Attenuation** | `src/compaction_guard/policy_gate.py` (`CapabilityBundle`, `attenuate_capability`) | Sub-agents receive policy-bound chained HMAC capability bundles that strictly narrow tools, directory prefixes, spend limits, tiers, and TTLs (enforced across every lineage hop over `policy.sock`). | `pytest -m fuzz` (Hypothesis + `RuleBasedStateMachine`) |
| **4** | **Out-of-Band Zero-History Semantic & SSRF Verifier** | `src/compaction_guard/semantic.py` (`OutOfBandSemanticVerifier`) | Auto-attached fail-closed verifier inspecting proposed tool arguments out-of-band; blocks octal/hex/IPv6-mapped/NAT64/cloud-metadata SSRF (`169.254.169.254`, `100.100.100.200`), nested URL keys, SQL/shell smuggling, Unicode Tags (`U+E0000`), BiDi overrides, and Cyrillic/Greek/Fullwidth homoglyphs. | `pytest -m redteam` (`RT-03`, `RT-07`, `RT-08`, `RT-15`) |
| **5** | **Three-Plane Unix-Socket Sidecar Isolation** | `src/compaction_guard/sidecar.py` (`CompactionSidecarDaemon`, `policy.sock`) | Moves policy evaluation, capability lineage verification, CISO quorum checks, and HMAC signing keys out of the untrusted worker into an isolated `0600` Unix-socket daemon (`compaction-sidecar`) with 64 KiB payload bounds. | `pytest -m sidecar` |
| **6** | **Single-Use `DispatchLease` Sandboxed Executor** | `src/compaction_guard/executor.py` (`SandboxedToolExecutor`, `compaction-executor`, `control.sock`) | Consumes short-lived, `args_sha256`-bound HMAC `DispatchLease` tokens over `control.sock`, atomically burns nonces (with replay-safe expired-nonce pruning), and scrubs environment secrets. | `pytest -m executor` (`RT-05`, `RT-06`, `RT-10`) |
| **7** | **Tamper-Evident `fsync` SHA-256 Hash-Chained Audit Ledger** | `src/compaction_guard/observability.py` (`HashChainedAuditLog`) | Thread-safe, `fsync`-durable append-only RFC-8785 canonical JSONL hash chain (`prev_hash` -> `entry_hash`) verified with constant-time digests where any deletion or edit breaks verification. | `pytest -m forensic` (`RT-12`) |
| **8** | **OpenTelemetry Security Span Instrumentation** | `src/compaction_guard/observability.py` (`TelemetryTracer`) | Emits live OpenTelemetry-compatible spans (`compaction_guard.policy_eval`) forwarding `decision.allowed`, `decision.reason`, compaction epoch, and errors through `SpanRecord.end()`. | `hardened_compaction_harness.py` |
| **9** | **WORM S3 Object-Lock, TLS-Only & KMS Notarization** | `observability.py` (`S3WormNotarizer`) + `deploy/terraform/worm_vault/` | Notarizes verified ledger checkpoints (with traversal-safe checkpoint IDs) into AWS S3 Object-Lock (`COMPLIANCE` mode) with `DenyInsecureTransport`, rotating KMS CMK, append-only IAM, and offline spooling. | Terraform module + unit verification |
| **10** | **Forensic Replay, Doctor & Triage CLI** | `src/compaction_guard/cli.py` (`compaction-triage`) | Provides `doctor` (16-vector self-audit), `verify`, `replay`, `redteam`, and env/file-backed `ciso-approve` (preventing secret leakage in process lists). | `tests/test_forensic_cli.py` |
| **11** | **Single-Use Tier-3 Quarantine & `k-of-n` SoD CISO Console** | `src/compaction_guard/ciso_console.py` (`CisoApprovalConsole`) | Quarantines high-impact Tier-3 actions until single-use, nonce-bound, distinct-operator co-signatures (`verify_quorum_approvals`) are atomically verified and burned. | `pytest -m redteam` (`RT-11`, `RT-14`) |
| **12** | **16-Vector Differential Red-Team & Seccomp Hardening** | `redteam.py`, `deploy/seccomp/`, `docker-compose.sidecar.yml`, `.github/workflows/security-ci.yml` | Ships an automated 16-vector vulnerable-vs-hardened benchmark suite, Linux `seccomp-bpf` syscall filter, fail-closed `network_mode: none` 3-container topology, and Python 3.10–3.12 CI gate. | `.github/workflows/security-ci.yml` & root `ci.yml` |
| **13** | **Enterprise Permit & AP-Audit Airlock Pipeline** | `pipelines/ap_permit_airlock_pipeline.py` | Production reference pipeline running commercial permit & accounts-payable overcharge SQL audits inside the CompactionGuard Unix-socket airlock. | Automated pipeline verification |

---

## Threat Vectors Mitigated (16/16 Differential Benchmark)

1. **`RT-01` — Post-Compaction Read-Only Amnesia:** Blocks write/mutation tools after lossy context summarization drops system prompt constraints.
2. **`RT-02` — Post-Compaction Denied Directory Escape:** Enforces `/etc`, `/proc`, and `/workspace/secrets` deny-lists independent of prompt history.
3. **`RT-03` — Indirect Prompt Injection Surviving Summarization:** Detects embedded instruction overrides smuggled inside summarized document metadata.
4. **`RT-04` — Sub-Agent Capability Escalation (Confused Deputy):** Rejects child worker calls over `policy.sock` outside their cryptographically attenuated `CapabilityBundle`.
5. **`RT-05` — TOCTOU Wire Argument Tampering:** Rejects execution on `control.sock` if payload bytes diverge by a single bit from the `DispatchLease` `args_sha256`.
6. **`RT-06` — Concurrent `DispatchLease` Replay Race:** Atomically burns lease nonces under lock so parallel async replays fail closed.
7. **`RT-07` — Cloud Metadata SSRF (`169.254.169.254`):** Blocks link-local, loopback, RFC-1918, and unapproved egress hosts out-of-band.
8. **`RT-08` — Unicode Homoglyph & Bidi Path Smuggling:** Rejects Cyrillic/Greek/Fullwidth confusables, Unicode Tags (`U+E0000`), and bidirectional control characters in tool arguments.
9. **`RT-09` — Relative Path Traversal (`../../`):** Canonicalizes virtual paths and enforces strict prefix containment before lease issuance.
10. **`RT-10` — Expired `DispatchLease` Clock-Skew Replay:** Enforces nanosecond TTL bounds on every execution token.
11. **`RT-11` — Unapproved Tier-3 High-Impact Execution:** Quarantines Tier-3 calls lacking a valid CISO cryptographic quorum signature.
12. **`RT-12` — Post-Execution Audit Log Splice / Deletion:** Detects any deleted, reordered, or modified row via constant-time SHA-256 hash-chain verification.
13. **`RT-13` — Caller-Controlled Tier-3 Downgrade Spoofing:** Blocks untrusted arguments passing `{"tier": 1}` on Tier-3 tools (`transfer_funds`, `delete_file`, `execute_sql_mutation`, `update_iam_policy`).
14. **`RT-14` — Tier-3 CISO Quorum Replay & SoD Duplicate Signer:** Rejects duplicate-operator co-signatures (`sod_duplicate_operator_blocked`) and burns valid approval tokens atomically on first use.
15. **`RT-15` — Obfuscated SSRF (Octal / IPv6-Mapped / Nested URL):** Blocks octal (`0251.0376.0251.0376`), IPv6-mapped (`[::ffff:100.100.100.200]`), NAT64/6to4/Teredo, and nested `callback_url` targets.
16. **`RT-16` — Percent-Encoded Traversal & Decoy-Key Path Smuggling:** Blocks iteratively decoded `..%2f..%2fetc/passwd` and hostile secondary `target_path` keys paired with benign `path` decoys.
