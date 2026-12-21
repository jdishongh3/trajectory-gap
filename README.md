# `trajectory-gap` (v1.0.0 GA) — Enterprise Agentic AI Security Engine: Sync/Async SDK, SLSA v1.0 `mcp.lock`, CycloneDX 1.6 AI-BOM, Persistent RBAC & Passkey Quorum

[![CI](https://github.com/jdishongh3/trajectory-gap/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/trajectory-gap/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/Release-v1.0.0_GA-10b981.svg)](https://github.com/jdishongh3/trajectory-gap/releases/tag/v1.0.0)
[![Security Lab](https://img.shields.io/badge/Interactive-Security_Lab-38bdf8.svg)](https://jdishongh3.github.io/trajectory-gap/lab.html)
[![Pitch Deck](https://img.shields.io/badge/Seed_%26_M%26A-10--Slide_Deck-0ea5e9.svg)](https://jdishongh3.github.io/trajectory-gap/deck.html)
[![CompactionGuard](https://img.shields.io/badge/Companion-CompactionGuard_v1.0.1-a78bfa.svg)](https://github.com/jdishongh3/compaction-guard)
[![Tests](https://img.shields.io/badge/CI_Tests-69%2F69_Green_%2B_Hypothesis-10b981.svg)](https://github.com/jdishongh3/trajectory-gap/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](pyproject.toml)
[![ISBN](https://img.shields.io/badge/Book_ISBN-979--8--1541--3749--9-f59e0b.svg)](#companion-monograph--founding-design-partner-program)

**`trajectory-gap`** is the MIT-licensed open-source CLI, GitHub Action, and Python/Pydantic v2 enforcement SDK powering **TrajectoryGate**—created by **Jacob William Dishongh** ([`@jdishongh3`](https://github.com/jdishongh3)), author of ***The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security*** (**ISBN `979-8-1541-3749-9`**).

---

## What's New in `v1.0.0` GA (Production/Stable Release)

1. **12-Control Cryptographic Self-Audit (`doctor.py`, `trajectory-gap doctor`) & Concurrency-Verified GA Stability**:
   Run `trajectory-gap doctor --config mcp.json --lockfile mcp.lock --policy enterprise_policy.json` in CI or production to execute 12 live adversarial & cryptographic invariant checks (Airlock Unicode smuggling, SSRF, `mcp.lock` drift, P-256 SLSA v1.0 attestation, CycloneDX 1.6 AI-BOM, SARIF 2.1.0, Policy-as-Code, `2-of-2` Passkey Quorum/SoD, TOCTOU/replay, Multi-Tenant RBAC, SQLite WAL SQL-row forgery detection, and Memory Vault rollback). Verified across **69/69** CI tests (**55** core unit/chaos/quorum tests + **14** CompactionGuard unit/chaos/red-team tests + Hypothesis stateful fuzzing) with 10-thread simultaneous replay race chaos testing (`1/10` atomic execution, `9/10` `REPLAY_BLOCKED`), PEP 561 `py.typed`, Python 3.10–3.12 CI matrix, and full [`CHANGELOG.md`](CHANGELOG.md).
2. **CycloneDX 1.6 AI-BOM / CBOM + P-256 SLSA v1.0 Attested `mcp.lock` + SARIF 2.1.0 (`bom_exporter.py`, `lock_attestation.py`, `sarif_exporter.py`, `action.yml`)**:
   Deterministic SHA-256 lockfiles, OpenSSL-verified NIST P-256 (`ES256`) DSSE / SLSA v1.0 attestations defeating dual-file PR tampering, CycloneDX 1.6 AI-BOM/CBOM JSON exports (`purl`, Policy SHA-256, `cryptoProperties`), and OASIS SARIF 2.1.0 GitHub Code Scanning alerts (`TG-MCP-001`..`TG-MCP-008`).
3. **Sync/Async Drop-In Agent SDK, Persistent Multi-Tenant RBAC & Hardened K8s/Prometheus Kit (`adapters.py`, `tenant_rbac.py`, `audit_ledger.py`, `Dockerfile`, `deploy/`)**:
   5-line `@guard.protect_tool` / `@guard.protect_async_tool`, zero-dep OpenAI/Anthropic sync+async interceptors & `wrap_mcp_client_call`, crash-safe SQLite WAL `tgk_*` Bearer API keys (`key-issue`/`key-list`/`key-revoke`), `/healthz` + Prometheus `/metrics`, non-root UID `10001` [`Dockerfile`](Dockerfile), read-only rootfs [`deploy/k8s-deployment.yaml`](deploy/k8s-deployment.yaml), and [`deploy/grafana-dashboard.json`](deploy/grafana-dashboard.json).
4. **Policy-as-Code, `2-of-N` FIDO2 Passkey Quorum, Signed Webhooks, Edge Proxies, Memory Vault & Live Lab ([Launch Live Lab →](https://jdishongh3.github.io/trajectory-gap/lab.html))**:
   Git-pinned policies ([`examples/enterprise_policy.json`](examples/enterprise_policy.json)), SSRF-hardened HMAC-SHA256 Slack/PagerDuty alerts & replay-safe callbacks, stdio & Streamable-HTTP/SSE MCP rug-pull proxies, hash-chained Memory Plane Rollback Vault, SIEM CEF/JSONL/OTLP exports, and our live `N = 100` Official MCP Registry audit ([`reports/MCP_REGISTRY_AUDIT.md`](reports/MCP_REGISTRY_AUDIT.md): **100.0%** missing digest pins, **11.0%** ambient secrets/auth headers, **2.0%** high-privilege surfaces).

---

## 60-Second Quickstart

```bash
git clone https://github.com/jdishongh3/trajectory-gap.git
cd trajectory-gap
python3 -m venv .venv && ./.venv/bin/pip install -e .

# 0. Verify all 12 built-in cryptographic & adversarial security controls in one command
./.venv/bin/trajectory-gap doctor --config examples/sample_mcp.json --lockfile examples/sample_mcp.lock --policy examples/enterprise_policy.json

# 1. Generate, sign (SLSA v1.0 DSSE P-256), export CycloneDX 1.6 AI-BOM & verify mcp.lock
./.venv/bin/trajectory-gap lock --config examples/sample_mcp.json --output mcp.lock
./.venv/bin/trajectory-gap keygen --out-private sec.pem --out-public sec.pub.pem
./.venv/bin/trajectory-gap attest --lockfile mcp.lock --private-key sec.pem --signer security@company.com --output mcp.lock.att.json
./.venv/bin/trajectory-gap bom --lockfile mcp.lock --policy examples/enterprise_policy.json --output mcp.cdx.json --sign-key sec.pem
./.venv/bin/trajectory-gap verify --config examples/sample_mcp.json --lockfile mcp.lock --attestation mcp.lock.att.json --public-key sec.pub.pem

# 2. Live JSON-RPC 2.0 MCP tools/list introspection & Memory Plane Rollback Vault demo
./.venv/bin/trajectory-gap inspect --server-id finance-mcp -- ./.venv/bin/python examples/mock_mcp_server.py
./.venv/bin/trajectory-gap vault-demo

# 3. Run the automated Drop-In SDK + 2-of-2 Passkey Quorum + OpenAI/Anthropic simulation
./.venv/bin/python examples/live_sdk_adapter_demo.py

# 4. Run the automated Rogue $48,500 Wire + TOCTOU Swap + Replay simulation (or --interactive)
./.venv/bin/python examples/live_rogue_wire_demo.py --auto-demo
```

### Add `mcp.lock` + SARIF 2.1.0 Code Scanning to Any GitHub Repository

```yaml
- name: Verify Signed MCP Lockfile & Emit SARIF 2.1.0
  uses: jdishongh3/trajectory-gap@v1.0.0
  with:
    config-path: "mcp.json"
    lockfile-path: "mcp.lock"
    attestation-path: "mcp.lock.att.json"
    public-key-path: "security/mcp-lock.pub.pem"
    sarif-output: "trajectorygate.sarif"

- name: Upload SARIF to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: "trajectorygate.sarif"
```

---

## Architecture Modules

| Module / Path | Role |
| :--- | :--- |
| `src/trajectory_gap/doctor.py` | **12-Control Self-Audit Engine**: `trajectory-gap doctor` verifying all 12 cryptographic/security invariants + live workspace config & policy checks. |
| `src/trajectory_gap/bom_exporter.py` | **CycloneDX 1.6 AI-BOM / CBOM Engine**: Emits CycloneDX 1.6 JSON (`purl`, Policy SHA-256, `cryptoProperties`) + NIST P-256 DSSE signature. |
| `deploy/` + `Dockerfile` | **Production Container & K8s Kit**: Non-root UID `10001` multi-stage `Dockerfile`, Docker Compose, read-only rootfs K8s `Deployment`, and Grafana dashboard. |
| `src/trajectory_gap/lock_attestation.py` | **P-256 SLSA v1.0 Attestation Engine**: Zero-dep NIST P-256 PEM keygen & DSSE v1 / in-toto SLSA v1.0 signing/verification (OpenSSL-verified). |
| `src/trajectory_gap/tenant_rbac.py` | **Multi-Tenant RBAC Registry**: SHA-256-hashed `tgk_*` Bearer API keys, tenant isolation, scope separation & anti-spoofing role enforcement. |
| `src/trajectory_gap/adapters.py` | **Sync/Async Agent SDK & MCP Wrapper**: `@guard.protect_tool`, `@guard.protect_async_tool`, OpenAI/Anthropic sync+async interceptors & `wrap_mcp_client_call`. |
| `src/trajectory_gap/webhook_dispatcher.py` | **Signed Webhook Dispatcher**: SSRF-hardened Slack Block Kit, PagerDuty Events v2 & SOAR notifications + `X-TrajectoryGate-Signature-256` callback verifier. |
| `src/trajectory_gap/sarif_exporter.py` | **SARIF 2.1.0 Exporter**: OASIS SARIF 2.1.0 generator (`TG-MCP-001`..`TG-MCP-008`, CWE/ATLAS tags, exact `mcp.json` line numbers) for GitHub Code Scanning. |
| `src/trajectory_gap/policy_engine.py` | **Policy-as-Code Rule Engine**: SHA-256-pinned declarative rules governing commit tiers, `DENY` blocks, `k-of-n` Quorums, and SoD roles. |
| `src/trajectory_gap/audit_ledger.py` | **SQLite WAL Persistent Audit Ledger**: Crash-safe proposals, Passkeys, consumed tokens & tamper-evident SHA-256/HMAC event chain. |
| `src/trajectory_gap/siem_exporter.py` | **SIEM & OpenTelemetry Exporter**: Zero-dep Splunk/Sentinel CEF, MITRE ATLAS JSONL, and OTLP/HTTP `resourceSpans` exporter. |
| `src/trajectory_gap/http_mcp_proxy.py` | **Streamable-HTTP/SSE Edge MCP Proxy**: Inline remote MCP rug-pull blocker, kill-switch API, `/metrics`, and `/api/v1/traces` lineage. |
| `src/trajectory_gap/passkey_auth.py` | **WebAuthn FIDO2 / NIST P-256 Verifier**: Zero-dep CBOR/COSE hardware attestation parser, `ES256` verifier, `rpIdHash`, `UP`/`UV`, and monotonic `signCount`. |
| `src/trajectory_gap/mcp_proxy.py` | **Live Stdio JSON-RPC 2.0 MCP Proxy**: Real `tools/list` SHA-256 verification, mid-session rug-pull kill-switch & `TIER_3` call gating. |
| `src/trajectory_gap/memory_vault.py` | **Memory Plane Rollback Vault**: SHA-256 hash-chained checkpoints, transitive taint blast-radius BFS, atomic rollback & signed 72h IR bundles. |
| `src/trajectory_gap/mcp_lock.py` | **`mcp.lock` Engine**: Canonical SHA-256 lockfile builder (pinning args, env/header value hashes, `cwd`, `autoApprove`) & CI drift/secret/SSRF verifier. |
| `src/trajectory_gap/commit_relay.py` | **Out-of-Band Commit Authority**: CSP/CSRF-hardened HTTP console + HTTPS Slack webhook + single-use parameter-bound HMAC token minting. |
| `src/trajectory_gap/airlock.py` | **Two-Room Pydantic Airlock**: Semantic bandwidth starvation — strips unlisted free-text fields and rejects covert Unicode Tag (`U+E0000`), BiDi, and zero-width (`Cf`) smuggling. |
| `src/trajectory_gap/mcp_pinning.py` | **MCP Manifest Registry**: Tool-level SHA-256 digest pinning & cross-server docstring-shadowing scanner. |
| `src/trajectory_gap/commit_ladder.py` | **Four-Plane Commit Ladder**: `Control`, `Context`, `Execution`, `Memory` plane taint isolation & circuit breakers. |
| `src/trajectory_gap/tcr_harness.py` | **Vendor-Neutral `TCR@N` Harness**: Multi-turn Trajectory Compromise Rate & 95% Wilson CI calculator. |
| `src/trajectory_gap/scorecard.py` | **25-Point CISO Scorecard & 72h IR**: Programmatic governance posture & volatile vector-memory IR plan. |
| `scripts/audit_mcp_registry.py` | **Official MCP Registry Scanner**: Empirical audit over `registry.modelcontextprotocol.io/v0.1/servers`. |

---

## Companion Monograph & Founding Design Partner Program

* ***The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security*** — Jacob William Dishongh (149 pp., ISBN `979-8-1541-3749-9`)
* **Enterprise Design Partners (Q1 2027):** Engineering and CISO teams deploying production MCP gateways or autonomous financial/ops agents can inquire about our 90-day Founding Design Partner program via [https://jdishongh3.github.io/trajectory-gap/](https://jdishongh3.github.io/trajectory-gap/).

---

## TrajectoryGate Ecosystem: CompactionGuard (`v1.0.1` GA)

**CompactionGuard** (`packages/compaction-guard/`) is TrajectoryGate's **Production/Stable (`v1.0.1` GA)** companion three-plane cryptographic policy airlock (`policy.sock` / `control.sock`), `O(1)` incremental taint cache & compaction window auditor, monotonic sub-agent capability attenuation, `k-of-n` SoD CISO Quorum console, power-loss torn-tail ledger recovery, and WORM S3 Object-Lock audit notarization package (Apache-2.0, PEP 561 `py.typed`, `ruff` + `mypy --strict`, verified across Python 3.10–3.12 in root CI).

* **Standalone Repository & Pinned Composite GitHub Action:** [https://github.com/jdishongh3/compaction-guard](https://github.com/jdishongh3/compaction-guard) (`uses: jdishongh3/compaction-guard@v1.0.1`)
* **Capabilities Inventory (15 Domains & 16-Vector Red-Team Matrix):** [`packages/compaction-guard/docs/CAPABILITIES.md`](packages/compaction-guard/docs/CAPABILITIES.md)
* **Three-Plane Unix-Socket Architecture & Incident Response Runbook:** [`packages/compaction-guard/docs/ARCHITECTURE.md`](packages/compaction-guard/docs/ARCHITECTURE.md) | [`packages/compaction-guard/docs/INCIDENT_RESPONSE_RUNBOOK.md`](packages/compaction-guard/docs/INCIDENT_RESPONSE_RUNBOOK.md)
* **Self-Audit Doctor, 50-Cycle Benchmark & Strict Typing CI:** `compaction-triage doctor --json` | `compaction-triage bench --cycles 50 --json` | `ruff` + `mypy --strict` | [`packages/compaction-guard/CHANGELOG.md`](packages/compaction-guard/CHANGELOG.md)

