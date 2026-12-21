# TrajectoryGate — CompactionGuard (`compaction-guard`)

> **Three-Plane Cryptographic Policy Airlock, Post-Compaction Constraint Enforcement, Capability Attenuation, and WORM S3 Object-Lock Audit Notarization for Agentic AI.**

Built by **TrajectoryGate** (`@jdishongh3`), **CompactionGuard** hardens autonomous and long-running LLM harnesses against **compaction constraint amnesia**, **indirect prompt injection**, **sub-agent privilege escalation**, and **TOCTOU tool-argument tampering**.

- **Capabilities Summary:** See [`docs/CAPABILITIES.md`](docs/CAPABILITIES.md) for the complete 13-domain capabilities inventory and 12-vector red-team mitigation matrix.
- **System Architecture:** See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the three-plane Unix-socket (`policy.sock` / `control.sock`) specification.

---

## Quickstart

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# 1. Run the full security & fuzzing test suite
pytest -v

# 2. Run the standalone three-plane streaming harness demo
python hardened_compaction_harness.py

# 3. Run the 12-vector differential red-team CLI scorecard
compaction-triage redteam
```

---

## Repository Layout

```text
trajectorygate-compaction-guard/
├── pyproject.toml                       # PEP 621 package config & CLI entrypoints
├── hardened_compaction_harness.py       # End-to-end streaming + 3-plane Unix-socket demo
├── docker-compose.sidecar.yml           # Isolated 3-container airlock topology
├── docs/
│   ├── CAPABILITIES.md                  # Executive & technical summary list of capabilities
│   └── ARCHITECTURE.md                  # Three-plane cryptographic design specification
├── src/compaction_guard/
│   ├── policy_gate.py                   # PolicyPin, SignedPolicyGate, CapabilityBundle, stream gate
│   ├── semantic.py                      # Out-of-band zero-history semantic & SSRF verifier
│   ├── sidecar.py                       # Unix-socket policy sidecar daemon (compaction-sidecar)
│   ├── executor.py                      # Sandboxed tool executor & single-use DispatchLease burner
│   ├── observability.py                 # HashChainedAuditLog, OpenTelemetry tracer, S3WormNotarizer
│   ├── ciso_console.py                  # Interactive Tier-3 quarantine & CISO quorum co-signer
│   ├── redteam.py                       # 12-vector vulnerable-vs-hardened differential harness
│   └── cli.py                           # Forensic verify/replay/triage CLI (compaction-triage)
├── pipelines/
│   └── ap_permit_airlock_pipeline.py    # Enterprise B2B permit & AP-audit airlocked pipeline
├── deploy/
│   ├── terraform/worm_vault/            # AWS S3 Object-Lock (COMPLIANCE) + KMS + append-only IAM
│   ├── seccomp/executor-seccomp.json    # Strict Linux seccomp-bpf syscall allowlist
│   └── Dockerfile.sidecar               # Hardened non-root sidecar/executor container image
├── scripts/
│   └── ship_to_github.py                # Autonomous Antigravity GitHub verifier & publisher
├── .agent/workflows/
│   └── ship-compaction-guard.md         # Native Antigravity slash-command workflow
├── .github/workflows/
│   └── security-ci.yml                  # Automated GitHub Actions security & fuzzing CI gate
└── tests/
    ├── test_redteam_matrix.py           # 12-vector adversarial regression tests
    ├── test_capabilities_and_fuzz.py    # Hypothesis property-based & stateful capability tests
    ├── test_sidecar_executor.py         # Live Unix-socket sidecar & executor race tests
    └── test_forensic_cli.py             # Forensic ledger tamper detection & replay CLI tests
```

---

## Forensic CLI Usage (`compaction-triage`)

```bash
# Verify SHA-256 hash-chain continuity of an agent session ledger
compaction-triage verify /path/to/session_audit.jsonl --json

# Deterministically replay recorded trajectories against a tightened policy pin
compaction-triage replay /path/to/session_audit.jsonl --policy strict_policy.json --json

# Execute the 12-vector differential red-team benchmark
compaction-triage redteam --json
```

## License

Apache License 2.0 — Copyright 2026 TrajectoryGate.
