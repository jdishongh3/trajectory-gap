# Changelog

All notable changes to **TrajectoryGate CompactionGuard (`compaction-guard`)** are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.1] — 2026-12-21 (Enterprise Operations, Benchmark & Static Analysis Release)

### Added
- **Reusable Composite GitHub Action (`action.yml`):** Injection-safe composite action binding all inputs strictly via `env:` variables inside an isolated virtualenv, supporting `doctor`, `redteam`, `bench`, `verify`, and `pytest` modes with `passed` workflow output.
- **Incident Response & WORM Forensic Runbook (`docs/INCIDENT_RESPONSE_RUNBOOK.md`):** Production SecOps SOPs covering terminal hygiene, exit-code severity matrix (`0`/`1`/`2`), offline S3 Object-Lock WORM triage, Tier-3 CISO quorum escalation, torn-tail vs. tamper differentiation, three-plane container containment, and AWS KMS break-glass recovery.
- **`O(1)` Incremental Taint Cache, Compaction Window Auditor & 50-Cycle Benchmark (`compaction.py`, `compaction-triage bench`):** Added `IncrementalTaintCache` (eager hash-set taint indexing with retroactive de-tainting), `CompactionWindowAuditor` (strips leaked indicators from authoritative sections and restores dropped `PolicyPin` clauses), and `compaction-triage bench --cycles 50 --max-p99-ms <ms> --json` reporting P50/P95/P99 compaction and live 3-plane Unix-socket latency.
- **Terminal Escape Sanitization & Power-Loss Torn-Tail Recovery (`observability.py`, `cli.py`):** Added `sanitize_terminal_text()` neutralizing ANSI OSC-52/CSI, C0/C1, BiDi, and Unicode Tag controls in CLI output, and `HashChainedAuditLog(..., recover_existing=True)` atomic `ftruncate`/`fsync` repair for uncommitted trailing partial JSON lines while still failing closed on committed-row tampering.
- **Strict Static Analysis CI Gates (`pyproject.toml`, `.github/workflows/security-ci.yml`):** Added `ruff check src tests` and `mypy --strict src` across Python 3.10–3.12 CI runs plus live `action.yml` composite smoke tests.

---

## [1.0.0] — 2026-12-21 (General Availability / Milestone 1.0 Parity)

### Security Hardening
- **Canonical Tier Floor & Non-Tier-3 Cap Enforcement (`policy_gate.py`):** Blocked caller-controlled tier downgrade spoofing (e.g., passing `{"tier": 1}` on `transfer_funds`), added `execute_sql_mutation` as Tier 3, and enforced `policy.max_tier` across all tiers (including Tier 2 under `max_tier=1`).
- **Single-Use Tier-3 CISO Token Burning & `k-of-n` SoD Quorum (`ciso_console.py`, `policy_gate.py`):** Added per-token cryptographic nonces, thread-safe single-use replay burning, and atomic `verify_quorum_approvals()` rejecting duplicate-operator Segregation of Duties violations.
- **TrajectoryGate `v1.0.0` SSRF & Covert Unicode Parity (`semantic.py`):** Upgraded `_is_ssrf_url` to block octal/hex/integer IPv4 (`0251.0376.0251.0376`), IPv4-mapped IPv6 (`[::ffff:100.100.100.200]`), 6to4/Teredo/NAT64/SIIT, AWS ECS/Alibaba/IPv6 IMDS (`169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`), embedded credentials, and nested URL keys; expanded Unicode checks to include Unicode Tags (`U+E0000..U+E007F`), zero-width/BiDi controls, Greek/Cyrillic/Fullwidth confusables, and NFKC regex normalization.
- **Multi-Key Path Smuggling & Percent-Encoded Traversal Defense (`policy_gate.py`):** Recursive inspection of all path-bearing argument keys plus iterative URL-decoding in `normalize_virtual_path`.
- **Fail-Closed Numeric, Stream & Semantic Defaults (`policy_gate.py`):** Rejected `NaN`/`Inf`/`bool` financial inputs, bound `CapabilityBundle` root lineages to `policy_hash` with full intermediate-hop expiry checks, auto-attached `OutOfBandSemanticVerifier` whenever `require_semantic_verification=True`, and hardened `guarded_generate_content_stream` against malformed JSON, tool-name switching, and unterminated deltas.
- **Wire, Concurrency & Deployment Hardening (`sidecar.py`, `executor.py`, `observability.py`, `cli.py`, `deploy/`):**
  - Forwarded `capability_lineage` and CISO quorum tokens over `policy.sock` with 64 KiB line bounds and `SIGINT`/`SIGTERM` shutdown.
  - Added dedicated `compaction-executor` CLI daemon fixing the premature-exit `docker-compose.sidecar.yml` entrypoint, bounded expired-nonce pruning, and fail-closed `CG_LEASE_SECRET` validation.
  - Made `HashChainedAuditLog` thread-safe and `fsync`-durable with constant-time hash comparisons, fixed live OpenTelemetry `SpanRecord` lifecycle, and sanitized `S3WormNotarizer` `checkpoint_id` against path traversal.
  - Added `DenyInsecureTransport` bucket policy and configurable `trusted_principal_arns` to `deploy/terraform/worm_vault/`, plus missing `chmod`/`fchmodat`/`fsync`/`clock_gettime` syscalls to `deploy/seccomp/executor-seccomp.json`.
  - Added `--secret-env` / `--secret-file` to `compaction-triage ciso-approve` to avoid exposing signing secrets in process command lines.

### Added
- **16-Vector Differential Red-Team Matrix & `compaction-triage doctor`:** Expanded red-team matrix with `RT-13`..`RT-16` and added `compaction-triage doctor --json` mirroring `trajectory-gap doctor`.
- **Milestone `v1.0.0` GA Packaging & Python 3.10–3.12 CI:** Single-source `_version.py`, PEP 561 `py.typed`, PEP 639 `license = "Apache-2.0"`, `Development Status :: 5 - Production/Stable`, and full Python 3.10/3.11/3.12 CI coverage in both `compaction-guard` and root `trajectory-gap` CI.

---

## [0.3.0] — 2026-12-21

### Added
- Initial release of TrajectoryGate CompactionGuard: `PolicyPin`, `SignedPolicyGate`, `CapabilityBundle`, `OutOfBandSemanticVerifier`, Unix-socket `policy.sock` sidecar and `control.sock` executor, `HashChainedAuditLog`, `S3WormNotarizer`, `CisoApprovalConsole`, `compaction-triage` CLI, 12-vector differential red-team suite, Terraform WORM vault, seccomp profile, and AP permit airlock pipeline.
