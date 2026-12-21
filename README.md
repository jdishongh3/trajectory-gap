# `trajectory-gap` (v0.7.0) — Drop-In Agent SDK, SARIF 2.1.0 `mcp.lock` Gate, Edge Proxies, Policy-as-Code, `k-of-n` Passkey Quorum & Signed Webhooks

[![CI](https://github.com/jdishongh3/trajectory-gap/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/trajectory-gap/actions/workflows/ci.yml)
[![Security Lab](https://img.shields.io/badge/Interactive-Security_Lab-38bdf8.svg)](https://jdishongh3.github.io/trajectory-gap/lab.html)
[![Pitch Deck](https://img.shields.io/badge/Seed_%26_M%26A-10--Slide_Deck-10b981.svg)](https://jdishongh3.github.io/trajectory-gap/deck.html)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](pyproject.toml)
[![ISBN](https://img.shields.io/badge/Book_ISBN-979--8--1541--3749--9-f59e0b.svg)](#companion-monograph--founding-design-partner-program)

**`trajectory-gap`** is the MIT-licensed open-source CLI, GitHub Action, and Python/Pydantic v2 enforcement SDK powering **TrajectoryGate**—created by **Jacob William Dishongh** ([`@jdishongh3`](https://github.com/jdishongh3)), author of ***The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security*** (**ISBN `979-8-1541-3749-9`**).

---

## What's New in `v0.7.0` (Drop-In Agent SDK, Signed Webhooks & SARIF 2.1.0 Code Scanning)

1. **5-Line Drop-In Agent SDK & OpenAI / Anthropic Interceptors (`adapters.py`, `examples/live_sdk_adapter_demo.py`)**:
   Wrap any Python tool with `@guard.protect_tool(...)` or intercept raw OpenAI `tool_call` and Anthropic `tool_use` blocks with zero third-party SDK dependencies — combining Two-Room Pydantic Airlocks, Policy-as-Code (`ALLOW`/`DENY`/`REQUIRE_APPROVAL`), `k-of-n` Passkey Quorum staging, TOCTOU swap blocking, and replay protection in one call.
2. **SSRF-Hardened Outbound Slack/PagerDuty/SOAR Webhooks & Signed Callbacks (`webhook_dispatcher.py`, `POST /api/v1/webhooks/decision`)**:
   Dispatches HMAC-SHA256-signed (`X-TrajectoryGate-Signature-256: t=<unix>,v1=<hex>`) Slack Block Kit, PagerDuty Events v2, and generic JSON alerts on every staged/denied action, verifies inbound callbacks with a 300s anti-replay window, and guarantees webhooks can never downgrade Passkey-mandatory `TIER_3` approvals.
3. **OASIS SARIF 2.1.0 GitHub Code Scanning Alerts (`sarif_exporter.py`, `trajectory-gap verify --sarif-out`, `action.yml`)**:
   Maps every `mcp.lock` drift, `@latest`, secret, `NODE_OPTIONS`, SSRF, and docstring-shadowing violation to `TG-MCP-001`..`TG-MCP-008` with CWE + MITRE ATLAS tags, CVSS `security-severity`, exact `mcp.json` line numbers, and deterministic `partialFingerprints` for `github/codeql-action/upload-sarif@v3`.
4. **Policy-as-Code, `k-of-n` Quorum FIDO2 SoD, SQLite WAL Ledger, Edge Proxies & Live Browser Lab ([Launch Live Lab →](https://jdishongh3.github.io/trajectory-gap/lab.html))**:
   Full Git-pinned policies ([`examples/enterprise_policy.json`](examples/enterprise_policy.json)), `2-of-N` Controller + CISO WebAuthn P-256 Quorum, stdio & Streamable-HTTP/SSE MCP rug-pull proxies, hash-chained Memory Plane Rollback Vault, SIEM CEF/JSONL/OTLP exports, and our live `N = 100` Official MCP Registry audit ([`reports/MCP_REGISTRY_AUDIT.md`](reports/MCP_REGISTRY_AUDIT.md): **100.0%** missing digest pins, **11.0%** ambient secrets/auth headers, **2.0%** high-privilege surfaces).

---

## 60-Second Quickstart

```bash
git clone https://github.com/jdishongh3/trajectory-gap.git
cd trajectory-gap
python3 -m venv .venv && ./.venv/bin/pip install -e .

# 1. Generate & verify a cryptographic mcp.lock file
./.venv/bin/trajectory-gap lock --config examples/sample_mcp.json --output mcp.lock
./.venv/bin/trajectory-gap verify --config examples/sample_mcp.json --lockfile mcp.lock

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
- name: Verify MCP Supply-Chain Lockfile & Emit SARIF 2.1.0
  uses: jdishongh3/trajectory-gap@v0.7.0
  with:
    config-path: "mcp.json"
    lockfile-path: "mcp.lock"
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
| `src/trajectory_gap/adapters.py` | **Drop-In Agent SDK & Adapters**: `@guard.protect_tool`, OpenAI `tool_call` & Anthropic `tool_use` zero-dep interceptors enforcing Airlock + Policy + Quorum + TOCTOU. |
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
