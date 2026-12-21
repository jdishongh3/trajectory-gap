# TrajectoryGate — CompactionGuard (`compaction-guard` v1.0.1 GA)

[![Security CI](https://github.com/jdishongh3/compaction-guard/actions/workflows/security-ci.yml/badge.svg)](https://github.com/jdishongh3/compaction-guard/actions/workflows/security-ci.yml)
[![Release](https://img.shields.io/badge/Release-v1.0.1_GA-10b981.svg)](https://github.com/jdishongh3/compaction-guard/releases/tag/v1.0.1)
[![TrajectoryGate Core](https://img.shields.io/badge/TrajectoryGate-trajectory--gap_v1.0.0-38bdf8.svg)](https://github.com/jdishongh3/trajectory-gap)
[![Verification](https://img.shields.io/badge/Tests-14_Unit_%2B_Hypothesis_%2B_16%2F16_RedTeam-0ea5e9.svg)](.github/workflows/security-ci.yml)
[![Static Checks](https://img.shields.io/badge/Quality-Ruff_%2B_Mypy_Strict-a78bfa.svg)](pyproject.toml)
[![Security Policy](https://img.shields.io/badge/Security-SECURITY.md-f59e0b.svg)](SECURITY.md)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](pyproject.toml)

> **Three-Plane Cryptographic Policy Airlock, Post-Compaction Constraint Enforcement, `k-of-n` CISO Quorum, Capability Attenuation, and WORM S3 Object-Lock Audit Notarization for Agentic AI.**

Built by **TrajectoryGate** ([`@jdishongh3`](https://github.com/jdishongh3)) as a **Production/Stable (`v1.0.1` GA)** companion runtime to [`trajectory-gap`](https://github.com/jdishongh3/trajectory-gap), **CompactionGuard** hardens autonomous and long-running LLM harnesses against **compaction constraint amnesia**, **indirect prompt injection**, **sub-agent privilege escalation**, **tier-downgrade spoofing**, **obfuscated SSRF**, and **TOCTOU tool-argument tampering** — backed by **14** deterministic unit/chaos/red-team tests + Hypothesis stateful capability fuzzing, **16/16** differential red-team vectors, `ruff` + `mypy --strict`, and a live **50-cycle** P50/P95/P99 benchmark across Python `3.10–3.12`.

- **Capabilities Summary:** See [`docs/CAPABILITIES.md`](docs/CAPABILITIES.md) for the complete 15-domain capabilities inventory and **16-vector** red-team mitigation matrix.
- **System Architecture:** See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the three-plane Unix-socket (`policy.sock` / `control.sock`) specification.
- **Incident Response Runbook:** See [`docs/INCIDENT_RESPONSE_RUNBOOK.md`](docs/INCIDENT_RESPONSE_RUNBOOK.md) for offline WORM S3 forensics, torn-tail crash recovery, containment, and KMS break-glass SOPs.
- **Security Policy:** See [`SECURITY.md`](SECURITY.md) for covered security boundaries and responsible disclosure.
- **Changelog:** See [`CHANGELOG.md`](CHANGELOG.md) for `v1.0.1` GA release notes and hardening history.

---

## Quickstart

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# 1. Run the zero-side-effect cryptographic self-audit doctor (16/16 vectors)
compaction-triage doctor --json

# 2. Run the full security, concurrency chaos & Hypothesis fuzzing suite
pytest -v

# 3. Run the standalone three-plane streaming harness demo
python hardened_compaction_harness.py

# 4. Run the 16-vector differential red-team CLI scorecard
compaction-triage redteam

# 5. Run the 50-cycle compaction & 3-plane Unix-socket P50/P95/P99 benchmark
compaction-triage bench --cycles 50 --json

# 6. Run static lint & strict type verification
ruff check src tests && mypy --strict src
```

### Add CompactionGuard to Any GitHub Actions Workflow (`action.yml`)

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
├── pyproject.toml                       # PEP 621 / PEP 639 v1.0.1 GA package, Ruff & Mypy strict config
├── action.yml                           # Reusable injection-safe composite GitHub Action (@v1.0.1)
├── CHANGELOG.md                         # Release history & v1.0.1 GA security hardening log
├── hardened_compaction_harness.py       # End-to-end streaming + 3-plane Unix-socket demo
├── docker-compose.sidecar.yml           # Isolated 3-container airlock topology (v1.0.1)
├── docs/
│   ├── CAPABILITIES.md                  # Executive & technical 15-domain / 16-vector matrix
│   ├── ARCHITECTURE.md                  # Three-plane cryptographic design specification
│   └── INCIDENT_RESPONSE_RUNBOOK.md     # Offline WORM triage, torn-tail recovery & KMS break-glass SOPs
├── src/compaction_guard/
│   ├── _version.py                      # Single-source version ("1.0.1")
│   ├── py.typed                         # PEP 561 typed package marker
│   ├── policy_gate.py                   # PolicyPin, SignedPolicyGate, CapabilityBundle, stream gate
│   ├── compaction.py                    # O(1) IncrementalTaintCache, CompactionWindowAuditor & benchmark
│   ├── semantic.py                      # Out-of-band zero-history semantic, Unicode & SSRF verifier
│   ├── sidecar.py                       # Unix-socket policy sidecar daemon (compaction-sidecar)
│   ├── executor.py                      # Sandboxed tool executor daemon (compaction-executor)
│   ├── observability.py                 # Thread-safe fsync HashChainedAuditLog + torn-tail recovery, sanitize_terminal_text, OTel, S3WormNotarizer
│   ├── ciso_console.py                  # Single-use Tier-3 quarantine & k-of-n SoD CISO console
│   ├── redteam.py                       # 16-vector vulnerable-vs-hardened differential harness
│   └── cli.py                           # Forensic verify/replay/doctor/redteam/bench CLI (compaction-triage)
├── pipelines/
│   └── ap_permit_airlock_pipeline.py    # Enterprise B2B permit & AP-audit airlocked pipeline
├── deploy/
│   ├── terraform/worm_vault/            # AWS S3 Object-Lock (COMPLIANCE) + TLS-only + KMS + IAM
│   ├── seccomp/executor-seccomp.json    # Strict Linux seccomp-bpf syscall allowlist
│   └── Dockerfile.sidecar               # Hardened non-root UID 10001 container with HEALTHCHECK
├── scripts/
│   └── ship_to_github.py                # Monorepo-safe verifier & standalone publisher
├── .agent/workflows/
│   └── ship-compaction-guard.md         # Native Antigravity slash-command workflow
├── .github/workflows/
│   └── security-ci.yml                  # Python 3.10–3.12 security, fuzzing & doctor CI gate
└── tests/
    ├── test_redteam_matrix.py           # 16-vector adversarial regression tests
    ├── test_capabilities_and_fuzz.py    # Hypothesis property-based & stateful capability tests
    ├── test_sidecar_executor.py         # Live Unix-socket sidecar, executor, quorum & chaos tests
    ├── test_forensic_cli.py             # Forensic ledger tamper, doctor, replay & GA parity tests
    └── test_compaction_and_recovery.py  # O(1) taint cache, auditor, OSC-52 sanitizer, torn-tail recovery & bench tests
```

---

## Forensic & Governance CLI Usage (`compaction-triage`)

```bash
# Run the 16-vector zero-side-effect cryptographic self-audit doctor
compaction-triage doctor --json

# Verify SHA-256 hash-chain continuity of an agent session ledger
compaction-triage verify /path/to/session_audit.jsonl --json

# Deterministically replay recorded trajectories against a tightened policy pin
compaction-triage replay /path/to/session_audit.jsonl --policy strict_policy.json --json

# Execute the 16-vector differential red-team benchmark
compaction-triage redteam --json

# Run the 50-cycle compaction audit & 3-plane Unix-socket P50/P95/P99 latency benchmark
compaction-triage bench --cycles 50 --max-p99-ms 25.0 --json

# Issue an out-of-band Tier-3 CISO co-signature reading key from env (avoids ps exposure)
CG_CISO_SECRET_HEX=<64-hex-chars> compaction-triage ciso-approve \
  --tool transfer_funds --args-sha256 <sha256> --operator ciso@company.com
```

## License

Apache License 2.0 — Copyright 2026 TrajectoryGate (Jacob William Dishongh).
