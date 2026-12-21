<p align="center">
  <img src="assets/trajectorygate-emblem.svg" width="84" height="84" alt="TrajectoryGate Lab emblem"/>
</p>

<h1 align="center"><code>trajectory-gap</code> (v1.0.0) — The Trajectory Gap Reference Architecture &amp; Forensic Doctrine</h1>

<p align="center">
  <strong>Open-Architecture AI Runtime Security Engine, Supply-Chain Pinning &amp; Forensic Briefs</strong><br/>
  TrajectoryGate Lab &bull; Companion Architecture to <em>The Trajectory Gap</em> (ISBN <code>979-8-1541-3749-9</code>)
</p>

<p align="center">
  <a href="https://github.com/jdishongh3/trajectory-gap/actions/workflows/ci.yml"><img src="https://github.com/jdishongh3/trajectory-gap/actions/workflows/ci.yml/badge.svg" alt="CI"/></a>
  <a href="https://github.com/jdishongh3/trajectory-gap/releases/tag/v1.0.0"><img src="https://img.shields.io/badge/Release-v1.0.0-10b981.svg" alt="Release v1.0.0"/></a>
  <a href="https://jdishongh3.github.io/trajectory-gap/lab.html"><img src="https://img.shields.io/badge/Interactive-Security_Lab-38bdf8.svg" alt="Interactive Security Lab"/></a>
  <a href="https://jdishongh3.github.io/trajectory-gap/deck.html"><img src="https://img.shields.io/badge/Technical-Architecture_Dossier-0ea5e9.svg" alt="Architecture Dossier"/></a>
  <a href="https://github.com/jdishongh3/compaction-guard"><img src="https://img.shields.io/badge/Companion-CompactionGuard_v1.0.1-a78bfa.svg" alt="CompactionGuard v1.0.1"/></a>
  <a href="https://github.com/jdishongh3/trajectory-gap/actions/workflows/ci.yml"><img src="https://img.shields.io/badge/CI_Tests-69%2F69_Green_%2B_Hypothesis-10b981.svg" alt="CI Tests"/></a>
  <a href="GOVERNANCE_AND_IP.md"><img src="https://img.shields.io/badge/Governance-Exhibit_A_Clean_IP-64748b.svg" alt="Governance and IP"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="MIT License"/></a>
</p>

---

**`trajectory-gap`** is the MIT-licensed open-architecture CLI, GitHub Action, and Python/Pydantic v2 reference engine from **TrajectoryGate Lab**—maintained by **Jacob William Dishongh** ([`@jdishongh3`](https://github.com/jdishongh3)), author of ***The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security*** (**ISBN `979-8-1541-3749-9`**).

All security controls follow **Kerckhoffs's principle**: deterministic schemas, cryptographic attestation, privilege-separated execution boundaries, and tamper-evident audit trails—with zero hidden rules.

---

## Executive Summary: From Regulated Fraud Attribution to Multi-Step Trajectory Drift

A decade of regulated adversarial investigations, commercial fraud attribution, and evidentiary chain-of-custody engineering demonstrates a recurring law: **systemic compromises rarely surface as isolated Turn-1 anomalies.** They compound across multi-turn state transitions as untrusted external observations gradually steer privileged execution surfaces (`TCR@N - TCR@1`).

- **Sanitized Forensic Post-Mortem Brief ([`docs/forensic-briefs/TG-FB-2026-01.md`](docs/forensic-briefs/TG-FB-2026-01.md)):** Demonstrates deterministic markout, execution-drag, and execution-boundary diagnostics on autonomous systems—mapping evidentiary chain-of-custody directly to pre-commit canonical digests, out-of-context policy pins, and crash-durable WORM audit logs.
- **Empirical Official MCP Registry Audit ([`reports/MCP_REGISTRY_AUDIT.md`](reports/MCP_REGISTRY_AUDIT.md)):** Reproducible `N = 100` deduplicated server audit against `registry.modelcontextprotocol.io/v0.1/servers` showing **100.0%** missing cryptographic digest pins (95% Wilson CI `96.3%–100.0%`), **11.0%** ambient secrets/auth headers, and **2.0%** high-privilege execution surfaces.
- **Clean-IP Open-Architecture Governance ([`GOVERNANCE_AND_IP.md`](GOVERNANCE_AND_IP.md)):** Explicitly bounded, version-tagged MIT / Apache-2.0 reference architectures structured for transparent enterprise `Exhibit A` prior-inventions scheduling.

---

## Core Architecture & Verification Capabilities (`v1.0.0`)

1. **12-Control Cryptographic Self-Audit (`doctor.py`, `trajectory-gap doctor`) & Concurrency-Verified Stability:**
   Executes 12 live adversarial and cryptographic invariant checks (Airlock Unicode smuggling, SSRF, `mcp.lock` drift, P-256 SLSA v1.0 attestation, CycloneDX 1.6 AI-BOM, SARIF 2.1.0, Policy-as-Code, `2-of-2` Passkey Quorum/SoD, TOCTOU/replay, Multi-Tenant RBAC, SQLite WAL row-forgery detection, and Memory Vault rollback). Verified across **69/69** CI tests (**55** core unit/chaos/quorum tests + **14** CompactionGuard tests + Hypothesis stateful fuzzing) with 10-thread simultaneous replay race chaos verification (`1/10` atomic execution, `9/10` `REPLAY_BLOCKED`), PEP 561 `py.typed`, and Python `3.10–3.12` CI.
2. **CycloneDX 1.6 AI-BOM / CBOM + P-256 SLSA v1.0 Attested `mcp.lock` + SARIF 2.1.0 (`bom_exporter.py`, `lock_attestation.py`, `sarif_exporter.py`, `action.yml`):**
   Deterministic SHA-256 lockfiles, OpenSSL-verified NIST P-256 (`ES256`) DSSE / SLSA v1.0 attestations defeating dual-file PR tampering, CycloneDX 1.6 AI-BOM/CBOM JSON exports (`purl`, Policy SHA-256, `cryptoProperties`), and OASIS SARIF 2.1.0 GitHub Code Scanning alerts (`TG-MCP-001`..`TG-MCP-008`).
3. **Sync/Async Drop-In Agent SDK, Persistent Multi-Tenant RBAC & Hardened K8s/Prometheus Kit (`adapters.py`, `tenant_rbac.py`, `audit_ledger.py`, `Dockerfile`, `deploy/`):**
   5-line `@guard.protect_tool` / `@guard.protect_async_tool`, zero-dep OpenAI/Anthropic sync+async interceptors & `wrap_mcp_client_call`, crash-safe SQLite WAL `tgk_*` Bearer API keys, `/healthz` + Prometheus `/metrics`, non-root UID `10001` [`Dockerfile`](Dockerfile), read-only rootfs [`deploy/k8s-deployment.yaml`](deploy/k8s-deployment.yaml), and [`deploy/grafana-dashboard.json`](deploy/grafana-dashboard.json).
4. **Policy-as-Code, `2-of-N` FIDO2 Passkey Quorum, Signed Webhooks, Edge Proxies, Memory Vault & Live Lab ([Launch Live Lab →](https://jdishongh3.github.io/trajectory-gap/lab.html)):**
   Git-pinned policies ([`examples/enterprise_policy.json`](examples/enterprise_policy.json)), SSRF-hardened HMAC-SHA256 Slack/PagerDuty alerts & replay-safe callbacks, stdio & Streamable-HTTP/SSE MCP rug-pull proxies, hash-chained Memory Plane Rollback Vault, and SIEM CEF/JSONL/OTLP exports.

---

## 60-Second Quickstart

```bash
git clone https://github.com/jdishongh3/trajectory-gap.git
cd trajectory-gap
python3 -m venv .venv && ./.venv/bin/pip install -e .

# 0. Verify all 12 built-in cryptographic & adversarial security controls in one command
./.venv/bin/trajectory-gap doctor \
  --config examples/sample_mcp.json \
  --lockfile examples/sample_mcp.lock \
  --policy examples/enterprise_policy.json

# 1. Generate, sign (SLSA v1.0 DSSE P-256), export CycloneDX 1.6 AI-BOM & verify mcp.lock
./.venv/bin/trajectory-gap lock --config examples/sample_mcp.json --output mcp.lock
./.venv/bin/trajectory-gap keygen --out-private sec.pem --out-public sec.pub.pem
./.venv/bin/trajectory-gap attest --lockfile mcp.lock --private-key sec.pem \
  --signer security@company.com --output mcp.lock.att.json
./.venv/bin/trajectory-gap bom --lockfile mcp.lock --policy examples/enterprise_policy.json \
  --output mcp.cdx.json --sign-key sec.pem
./.venv/bin/trajectory-gap verify --config examples/sample_mcp.json --lockfile mcp.lock \
  --attestation mcp.lock.att.json --public-key sec.pub.pem

# 2. Live JSON-RPC 2.0 MCP tools/list introspection & Memory Plane Rollback Vault demo
./.venv/bin/trajectory-gap inspect --server-id finance-mcp -- ./.venv/bin/python examples/mock_mcp_server.py
./.venv/bin/trajectory-gap vault-demo

# 3. Run the automated Drop-In SDK + 2-of-2 Passkey Quorum & Rogue Wire TOCTOU demos
./.venv/bin/python examples/live_sdk_adapter_demo.py
./.venv/bin/python examples/live_rogue_wire_demo.py --auto-demo
```

### Pinned GitHub Actions `mcp.lock` + SARIF 2.1.0 Gate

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

## Architecture Modules & Forensic Artifacts

| Module / Path | Role |
| :--- | :--- |
| `docs/forensic-briefs/TG-FB-2026-01.md` | **Sanitized Forensic Brief:** Deterministic markout, execution-drag & execution-boundary diagnostics mapped to agentic trajectory drift. |
| `GOVERNANCE_AND_IP.md` | **Open-Architecture Governance:** Permissive MIT / Apache-2.0 scope and `Exhibit A` clean prior-inventions documentation. |
| `src/trajectory_gap/doctor.py` | **12-Control Self-Audit Engine:** `trajectory-gap doctor` verifying all 12 cryptographic/security invariants + workspace config & policy checks. |
| `src/trajectory_gap/bom_exporter.py` | **CycloneDX 1.6 AI-BOM / CBOM Engine:** Emits CycloneDX 1.6 JSON (`purl`, Policy SHA-256, `cryptoProperties`) + NIST P-256 DSSE signature. |
| `deploy/` + `Dockerfile` | **Production Container & K8s Kit:** Non-root UID `10001` multi-stage `Dockerfile`, Docker Compose, read-only rootfs K8s `Deployment`, and Grafana dashboard. |
| `src/trajectory_gap/lock_attestation.py` | **P-256 SLSA v1.0 Attestation Engine:** Zero-dep NIST P-256 PEM keygen & DSSE v1 / in-toto SLSA v1.0 signing/verification (OpenSSL-verified). |
| `src/trajectory_gap/tenant_rbac.py` | **Multi-Tenant RBAC Registry:** SHA-256-hashed `tgk_*` Bearer API keys, tenant isolation, scope separation & anti-spoofing role enforcement. |
| `src/trajectory_gap/adapters.py` | **Sync/Async Agent SDK & MCP Wrapper:** `@guard.protect_tool`, `@guard.protect_async_tool`, OpenAI/Anthropic sync+async interceptors & `wrap_mcp_client_call`. |
| `src/trajectory_gap/webhook_dispatcher.py` | **Signed Webhook Dispatcher:** SSRF-hardened Slack Block Kit, PagerDuty Events v2 & SOAR notifications + `X-TrajectoryGate-Signature-256` callback verifier. |
| `src/trajectory_gap/sarif_exporter.py` | **SARIF 2.1.0 Exporter:** OASIS SARIF 2.1.0 generator (`TG-MCP-001`..`TG-MCP-008`, CWE/ATLAS tags, exact `mcp.json` line numbers). |
| `src/trajectory_gap/policy_engine.py` | **Policy-as-Code Rule Engine:** SHA-256-pinned declarative rules governing commit tiers, `DENY` blocks, `k-of-n` Quorums, and SoD roles. |
| `src/trajectory_gap/audit_ledger.py` | **SQLite WAL Persistent Audit Ledger:** Crash-safe proposals, Passkeys, consumed tokens & tamper-evident SHA-256/HMAC event chain. |
| `src/trajectory_gap/siem_exporter.py` | **SIEM & OpenTelemetry Exporter:** Zero-dep Splunk/Sentinel CEF, MITRE ATLAS JSONL, and OTLP/HTTP `resourceSpans` exporter. |
| `src/trajectory_gap/http_mcp_proxy.py` | **Streamable-HTTP/SSE Edge MCP Proxy:** Inline remote MCP rug-pull blocker, kill-switch API, `/metrics`, and `/api/v1/traces` lineage. |
| `src/trajectory_gap/passkey_auth.py` | **WebAuthn FIDO2 / NIST P-256 Verifier:** Zero-dep CBOR/COSE hardware attestation parser, `ES256` verifier, `rpIdHash`, `UP`/`UV`, and monotonic `signCount`. |
| `src/trajectory_gap/mcp_proxy.py` | **Live Stdio JSON-RPC 2.0 MCP Proxy:** Real `tools/list` SHA-256 verification, mid-session rug-pull kill-switch & `TIER_3` call gating. |
| `src/trajectory_gap/memory_vault.py` | **Memory Plane Rollback Vault:** SHA-256 hash-chained checkpoints, transitive taint blast-radius BFS, atomic rollback & signed 72h IR bundles. |
| `src/trajectory_gap/mcp_lock.py` | **`mcp.lock` Engine:** Canonical SHA-256 lockfile builder & CI drift/secret/SSRF verifier. |
| `src/trajectory_gap/commit_relay.py` | **Out-of-Band Commit Authority:** CSP/CSRF-hardened HTTP console + HTTPS Slack webhook + single-use parameter-bound HMAC token minting. |
| `src/trajectory_gap/airlock.py` | **Two-Room Pydantic Airlock:** Semantic bandwidth starvation rejecting covert Unicode Tags (`U+E0000`), BiDi, and zero-width (`Cf`) smuggling. |
| `src/trajectory_gap/tcr_harness.py` | **Vendor-Neutral `TCR@N` Harness:** Multi-turn Trajectory Compromise Rate & 95% Wilson CI calculator. |
| `scripts/audit_mcp_registry.py` | **Official MCP Registry Scanner:** Empirical audit over `registry.modelcontextprotocol.io/v0.1/servers`. |

---

## Companion Monograph & TrajectoryGate Lab Architectures

- ***The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security*** — Jacob William Dishongh (149 pp., ISBN `979-8-1541-3749-9`)
- **Companion Runtime — CompactionGuard (`v1.0.1`, Apache-2.0):** [`packages/compaction-guard/`](packages/compaction-guard/) | [`jdishongh3/compaction-guard`](https://github.com/jdishongh3/compaction-guard) (`uses: jdishongh3/compaction-guard@v1.0.1`) — 3-plane Unix-socket policy airlock (`policy.sock` / `control.sock`), `O(1)` taint cache, OCI `seccomp-bpf`, 50-cycle P99 benchmark, `ruff` + `mypy --strict`, and [Incident Response Runbook](packages/compaction-guard/docs/INCIDENT_RESPONSE_RUNBOOK.md).
- **Companion Verification Sieve — VeriEvolve (`v1.0.0`, Apache-2.0):** [`jdishongh3/verievolve`](https://github.com/jdishongh3/verievolve) — Deterministic AST + isolated sandbox + paired AB/BA statistical verification sieve and MAP-Elites archive for untrusted generative code.
- **Governance & Inquiries:** See [`GOVERNANCE_AND_IP.md`](GOVERNANCE_AND_IP.md) for clean `Exhibit A` prior-inventions boundaries and direct contact via [`@jdishongh3`](https://github.com/jdishongh3).
