<p align="center">
  <img src="assets/trajectorygate-emblem.svg" width="84" height="84" alt="TrajectoryGate Lab emblem"/>
</p>

<h1 align="center">CompactionGuard (<code>compaction-guard</code> v1.0.1)</h1>

<p align="center">
  <strong>Privilege-Separated 3-Plane Unix-Socket Security Runtime for Tool-Using LLM Agents</strong><br/>
  TrajectoryGate Lab Reference Architecture &bull; Post-Compaction Constraint Pinning &bull; O(1) Incremental Taint Cache &bull; <code>seccomp-bpf</code> &bull; Single-Use <code>DispatchLease</code> &bull; WORM S3 Auditability
</p>

<p align="center">
  <a href="https://github.com/jdishongh3/compaction-guard/actions/workflows/security-ci.yml"><img src="https://github.com/jdishongh3/compaction-guard/actions/workflows/security-ci.yml/badge.svg" alt="Security CI"/></a>
  <a href="https://github.com/jdishongh3/compaction-guard/releases/tag/v1.0.1"><img src="https://img.shields.io/badge/Release-v1.0.1-10b981.svg" alt="Release v1.0.1"/></a>
  <a href="https://github.com/jdishongh3/trajectory-gap"><img src="https://img.shields.io/badge/Companion-trajectory--gap_v1.0.0-38bdf8.svg" alt="TrajectoryGate Core"/></a>
  <a href=".github/workflows/security-ci.yml"><img src="https://img.shields.io/badge/Tests-14_Unit_%2B_Hypothesis_%2B_16%2F16_RedTeam-0ea5e9.svg" alt="Tests"/></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/Quality-Ruff_%2B_Mypy_Strict-a78bfa.svg" alt="Ruff and Mypy Strict"/></a>
  <a href="GOVERNANCE_AND_IP.md"><img src="https://img.shields.io/badge/Governance-Exhibit_A_Clean_IP-64748b.svg" alt="Governance and IP"/></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Security-SECURITY.md-f59e0b.svg" alt="Security Policy"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="Apache-2.0 License"/></a>
</p>

---

**CompactionGuard** is an open-architecture Python runtime from **TrajectoryGate Lab** ([`@jdishongh3`](https://github.com/jdishongh3)) that enforces deterministic execution boundaries outside mutable LLM context windows. It prevents **post-compaction constraint amnesia**, **indirect prompt-injection tool hijack**, **sub-agent privilege escalation**, **tier-downgrade spoofing**, **obfuscated SSRF**, and **TOCTOU argument tampering**—verified across **14** deterministic unit/chaos/red-team tests, Hypothesis stateful capability fuzzing, **16/16** differential red-team vectors, `ruff check`, `mypy --strict`, and a live **50-cycle** P50/P95/P99 latency benchmark on Python `3.10–3.12`.

- **System Architecture:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — three-plane `policy.sock` / `control.sock` protocol specification.
- **Capabilities Matrix:** [`docs/CAPABILITIES.md`](docs/CAPABILITIES.md) — 15-domain engineering inventory and 16-vector differential threat matrix.
- **Incident Response Runbook:** [`docs/INCIDENT_RESPONSE_RUNBOOK.md`](docs/INCIDENT_RESPONSE_RUNBOOK.md) — offline S3 Object-Lock WORM triage, torn-tail crash recovery, and AWS KMS break-glass SOPs.
- **Governance & IP:** [`GOVERNANCE_AND_IP.md`](GOVERNANCE_AND_IP.md) — Apache-2.0 scope and clean `Exhibit A` prior-inventions boundary.
- **Security Policy & Changelog:** [`SECURITY.md`](SECURITY.md) | [`CHANGELOG.md`](CHANGELOG.md)

---

## Enterprise Risk-Tiered Adoption Model

Production security programs underwrite blast radius rather than forcing maximum isolation onto every internal copilot. CompactionGuard composes cleanly across three progressive adoption tiers:

| Risk Tier | Target Agent Workload | Recommended CompactionGuard Controls | Overhead & Ergonomics |
| :--- | :--- | :--- | :--- |
| **Tier 2 — Low-Risk Internal / Read-Only Copilots** | Internal documentation Q&A, read-only lookup assistants, developer triage copilots | In-process `PolicyPin` + `SignedPolicyGate` + `TelemetryTracer` W3C OpenTelemetry spans | Sub-millisecond in-process checks (`<0.1 ms`), zero extra containers or daemons |
| **Tier 1 — Standard Authenticated Workflow Agents** | Ticketing, CRM updates, internal PR automation, bounded write tools | Single-socket `compaction-sidecar` (`policy.sock`) + `OutOfBandSemanticVerifier` (SSRF/SQLi/Unicode pre-scanner) + `O(1)` `IncrementalTaintCache` + S3 `GOVERNANCE` ledger retention | Out-of-process key isolation with `~0.07 ms` P99 compaction audit |
| **Tier 0 — High-Consequence Infrastructure, Financial & Regulated PII Agents** | Production IAM/DB mutations, treasury/payment dispatch, regulated data pipelines | Full **3-plane UDS** (`agent-worker` / `compaction-sidecar` / `compaction-executor` on `policy.sock` + `control.sock`) + OCI `seccomp-bpf` & non-root read-only containers + `fsync` `HashChainedAuditLog` with torn-tail recovery + `k-of-n` SoD CISO Quorum + AWS KMS & S3 Object-Lock `COMPLIANCE` WORM notarization | `~1.35 ms` P99 full 3-plane lease-mint + burn-and-execute round-trip (`benchmarks/perf_budgets.json`) |

---

## Engineering Scar Tissue & Non-Obvious Seams

Three concrete OS, cloud-IAM, and durability failure modes encountered when hardening real agent runtimes—and how CompactionGuard handles them deterministically:

1. **`ENOSYS (38)` vs. `EPERM (1)` in OCI `seccomp-bpf` (`deploy/seccomp/executor-seccomp.json`):** Modern `glibc` calls `clone3` inside `pthread_create` and only falls back to legacy `clone` when the kernel returns `ENOSYS (38)`; returning `EPERM (1)` causes silent thread-creation aborts in containerized Python runtimes. Our profile explicitly returns `errnoRet: 38` (`ENOSYS`) on `clone3` and `io_uring_setup` / `io_uring_enter` / `io_uring_register` (blocking async `io_uring` syscall-bypass rings while keeping `glibc` thread fallback deterministic).
2. **ARN-Bound S3 WORM Governance & KMS Untag Locks (`deploy/terraform/worm_vault/main.tf`):** Relying on `aws:ResourceTag` conditions inside S3 bucket-level control-plane policies fails open on several bucket operations. Our Terraform WORM vault binds `DenyInsecureTransport` and explicit `s3:DeleteObject` / `s3:BypassGovernanceRetention` / `s3:PutBucketObjectLockConfiguration` denials directly to deterministic bucket ARNs, paired with explicit `kms:UntagResource`, `kms:DisableKey`, `kms:ScheduleKeyDeletion`, and `kms:PutKeyPolicy` denies on the notarizer role.
3. **Crash-Durable `fsync` Ledgers & `O(1)` Recursive Taint Indexing (`observability.py`, `compaction.py`):** Sudden OOM kills mid-write leave partial trailing JSON lines without breaking prior committed hashes. `HashChainedAuditLog(..., recover_existing=True)` performs an atomic `os.ftruncate` + `os.fsync` back to the last complete newline while continuing to fail closed (`RuntimeError`) if any committed row fails SHA-256 chain verification. Simultaneously, `IncrementalTaintCache` maintains eager hash-set taint indexes with retroactive de-tainting so audit latency stays flat (`~0.07 ms` P99) across 50+ recursive compaction cycles.

---

## Quickstart & Verification Gates

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# 1. Static lint & strict typing (0 errors)
ruff check src tests
mypy --strict src

# 2. Full unit, sidecar/executor, compaction recovery & Hypothesis fuzzing suite
pytest -v

# 3. Zero-side-effect cryptographic self-audit doctor (16/16 vectors)
compaction-triage doctor --json

# 4. 50-cycle compaction audit & 3-plane Unix-socket P50/P95/P99 latency benchmark
compaction-triage bench --cycles 50 --max-p99-ms 25.0 --json

# 5. Standalone three-plane streaming harness demo
python hardened_compaction_harness.py
```

### Pinned GitHub Actions CI Integration (`action.yml`)

```yaml
- name: Run CompactionGuard Cryptographic Doctor
  uses: jdishongh3/compaction-guard@v1.0.1
  with:
    mode: "doctor"

- name: Enforce 50-Cycle Compaction & 3-Plane UDS P99 Budget
  uses: jdishongh3/compaction-guard@v1.0.1
  with:
    mode: "bench"
    cycles: "50"
    max-p99-ms: "25.0"
```

---

## Repository Layout

```text
compaction-guard/
├── pyproject.toml                       # PEP 621 / PEP 639 package, Ruff & Mypy strict config
├── action.yml                           # Injection-safe composite GitHub Action (@v1.0.1)
├── GOVERNANCE_AND_IP.md                 # Open-architecture scope & Exhibit A clean-IP boundary
├── CHANGELOG.md                         # Release history & security hardening log
├── .dockerignore                        # Clean minimal container build context
├── hardened_compaction_harness.py       # End-to-end streaming + 3-plane Unix-socket demo
├── docker-compose.sidecar.yml           # Isolated 3-container airlock topology
├── benchmarks/
│   └── perf_budgets.json                # Machine-readable P99 compaction & UDS CI budgets
├── docs/
│   ├── ARCHITECTURE.md                  # Three-plane cryptographic design specification
│   ├── CAPABILITIES.md                  # 15-domain inventory & 16-vector threat matrix
│   └── INCIDENT_RESPONSE_RUNBOOK.md     # Offline WORM triage, torn-tail recovery & KMS SOPs
├── src/compaction_guard/
│   ├── _version.py                      # Single-source version ("1.0.1")
│   ├── py.typed                         # PEP 561 typed package marker
│   ├── policy_gate.py                   # PolicyPin, SignedPolicyGate, CapabilityBundle, stream gate
│   ├── compaction.py                    # O(1) IncrementalTaintCache, CompactionWindowAuditor & bench
│   ├── semantic.py                      # Out-of-band zero-history semantic, Unicode & SSRF verifier
│   ├── sidecar.py                       # Unix-socket policy sidecar daemon (compaction-sidecar)
│   ├── executor.py                      # Sandboxed tool executor daemon (compaction-executor)
│   ├── observability.py                 # fsync HashChainedAuditLog + torn-tail recovery, OSC-52 sanitizer, OTel, S3WormNotarizer
│   ├── ciso_console.py                  # Single-use Tier-3 quarantine & k-of-n SoD CISO console
│   ├── redteam.py                       # 16-vector vulnerable-vs-hardened differential harness
│   └── cli.py                           # Forensic verify/replay/doctor/redteam/bench CLI (compaction-triage)
├── deploy/
│   ├── terraform/worm_vault/            # AWS S3 Object-Lock (COMPLIANCE) + ARN-bound TLS/KMS IAM
│   ├── seccomp/executor-seccomp.json    # OCI seccomp-bpf profile (ENOSYS on clone3 & io_uring_*)
│   └── Dockerfile.sidecar               # Hardened non-root UID 10001 container with HEALTHCHECK
├── .github/workflows/
│   └── security-ci.yml                  # Python 3.10–3.12 ruff, mypy --strict, fuzz, bench & action CI
└── tests/
    ├── test_redteam_matrix.py           # 16-vector adversarial regression tests
    ├── test_capabilities_and_fuzz.py    # Hypothesis property-based & stateful capability tests
    ├── test_sidecar_executor.py         # Live Unix-socket sidecar, executor, quorum & chaos tests
    ├── test_forensic_cli.py             # Forensic ledger tamper, doctor, replay & GA parity tests
    └── test_compaction_and_recovery.py  # O(1) taint cache, auditor, OSC-52 sanitizer, torn-tail recovery & bench tests
```

## License

Apache License 2.0 ([LICENSE](LICENSE)) — Copyright 2026 Jacob William Dishongh (TrajectoryGate Lab). See [GOVERNANCE_AND_IP.md](GOVERNANCE_AND_IP.md) for clean `Exhibit A` prior-inventions documentation.
