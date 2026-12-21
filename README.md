# `trajectory-gap` (v0.9.0) — Sync/Async SDK, SLSA v1.0 Attested `mcp.lock`, CycloneDX 1.6 AI-BOM, Persistent RBAC & K8s/Prometheus

[![CI](https://github.com/jdishongh3/trajectory-gap/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/trajectory-gap/actions/workflows/ci.yml)
[![Security Lab](https://img.shields.io/badge/Interactive-Security_Lab-38bdf8.svg)](https://jdishongh3.github.io/trajectory-gap/lab.html)
[![Pitch Deck](https://img.shields.io/badge/Seed_%26_M%26A-10--Slide_Deck-10b981.svg)](https://jdishongh3.github.io/trajectory-gap/deck.html)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](pyproject.toml)
[![ISBN](https://img.shields.io/badge/Book_ISBN-979--8--1541--3749--9-f59e0b.svg)](#companion-monograph--founding-design-partner-program)

**`trajectory-gap`** is the MIT-licensed open-source CLI, GitHub Action, and Python/Pydantic v2 enforcement SDK powering **TrajectoryGate**—created by **Jacob William Dishongh** ([`@jdishongh3`](https://github.com/jdishongh3)), author of ***The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security*** (**ISBN `979-8-1541-3749-9`**).

---

## What's New in `v0.9.0` (CycloneDX 1.6 AI-BOM/CBOM, Persistent SQLite RBAC & Hardened K8s/Prometheus Kit)

1. **CycloneDX 1.6 AI-BOM / MCP-BOM / CBOM Generator & P-256 DSSE Signer (`bom_exporter.py`, `trajectory-gap bom`)**:
   Generates compliance-ready **CycloneDX 1.6** JSON inventories (`specVersion: "1.6"`) listing every pinned MCP server (`SHA-256`, standardized npm/PyPI/OCI `purl`, ambient env footprint, risk posture), Policy-as-Code bundle SHA-256, cryptographic algorithm inventory (`cryptoProperties`), dependency graph, and optional NIST P-256 (`ES256`) DSSE signature.
2. **Crash-Safe Persistent SQLite WAL Multi-Tenant RBAC & Key Management CLI (`audit_ledger.py`, `tenant_rbac.py`, `key-issue` / `key-list` / `key-revoke`, `relay --rbac`)**:
   Persists SHA-256-hashed `tgk_*` Bearer API keys and revocations across restarts in SQLite WAL (`rbac_keys` table) while chaining `API_KEY_ISSUED` / `API_KEY_REVOKED` events into the tamper-evident hash-chained audit ledger.
3. **Production Observability (`/healthz`, `/readyz`, Prometheus `/metrics`) & Hardened Deployment Kit (`Dockerfile`, `deploy/`)**:
   Adds native Prometheus exposition metrics (`trajectorygate_relay_proposals_total`, `trajectorygate_relay_audit_events_total`, `trajectorygate_relay_passkeys_enrolled`, `trajectorygate_relay_rbac_keys_active`) alongside a multi-stage non-root UID `10001` [`Dockerfile`](Dockerfile), [`deploy/docker-compose.yml`](deploy/docker-compose.yml), read-only rootfs [`deploy/k8s-deployment.yaml`](deploy/k8s-deployment.yaml), and importable [`deploy/grafana-dashboard.json`](deploy/grafana-dashboard.json).
4. **Full Defense Stack (`v0.1.0`–`v0.8.0`)**:
   OpenSSL-verified NIST P-256 DSSE / SLSA v1.0 `mcp.lock` attestations (`lock_attestation.py`), sync & `asyncio` SDK + OpenAI/Anthropic/`mcp` client adapters (`adapters.py`), OASIS SARIF 2.1.0 GitHub Action (`sarif_exporter.py`), SSRF-hardened signed Slack/PagerDuty webhooks (`webhook_dispatcher.py`), Policy-as-Code + `2-of-N` FIDO2 Passkey Quorum (`policy_engine.py`), stdio & HTTP/SSE Edge Proxies, Memory Rollback Vault, SIEM CEF/JSONL/OTLP exports, and Live Browser Lab ([Launch Live Lab →](https://jdishongh3.github.io/trajectory-gap/lab.html)).

---

## 60-Second Quickstart

```bash
git clone https://github.com/jdishongh3/trajectory-gap.git
cd trajectory-gap
python3 -m venv .venv && ./.venv/bin/pip install -e .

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
  uses: jdishongh3/trajectory-gap@v0.9.0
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
