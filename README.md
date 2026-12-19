# `trajectory-gap` (v0.4.0) — `mcp.lock`, Stdio/HTTP-SSE MCP Edge Proxies, WebAuthn P-256 Commit Authority & Memory Vault

[![CI](https://github.com/jdishongh3/trajectory-gap/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/trajectory-gap/actions/workflows/ci.yml)
[![Portfolio](https://img.shields.io/badge/TrajectoryGate-Live_Docs-38bdf8.svg)](https://jdishongh3.github.io/trajectory-gap/)
[![Pitch Deck](https://img.shields.io/badge/Seed_%26_M%26A-10--Slide_Deck-10b981.svg)](https://jdishongh3.github.io/trajectory-gap/deck.html)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](pyproject.toml)
[![ISBN](https://img.shields.io/badge/Book_ISBN-979--8--1541--3749--9-f59e0b.svg)](#companion-monograph--founding-design-partner-program)

**`trajectory-gap`** is the MIT-licensed open-source CLI, GitHub Action, and Python/Pydantic v2 enforcement SDK powering **TrajectoryGate**—created by **Jacob William Dishongh** ([`@jdishongh3`](https://github.com/jdishongh3)), author of ***The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security*** (**ISBN `979-8-1541-3749-9`**).

---

## What's New in `v0.4.0` (Streamable-HTTP/SSE Edge MCP Proxy + Zero-Dep WebAuthn P-256 Passkey Step-Up)

1. **Inline Streamable-HTTP & SSE Remote MCP Edge Gateway Proxy (`http_mcp_proxy.py`, `trajectory-gap inspect-remote` / `http-proxy`)**:
   Sits inline in front of remote HTTP/SSE MCP servers (Cloudflare Workers MCP, Zapier remote MCP, enterprise SaaS MCPs) with fail-closed upstream SSRF guards, live `tools/list` SHA-256 rug-pull blocking (`-32001`), instant operator-authenticated kill-switch (`POST /admin/kill-switch`), covert Unicode argument blocking (`-32004`), `TIER_3` Commit Relay gating (`-32003`), `/metrics`, and `/api/v1/traces` taint-to-commit lineage.
2. **Zero-Dependency W3C WebAuthn FIDO2 / NIST P-256 (`ES256`) Asymmetric Step-Up (`passkey_auth.py` + `/console`)**:
   Verifies NIST P-256 (`secp256r1`, OpenSSL-interoperable) WebAuthn assertions bound directly to the canonical commit digest challenge (`action_id`, `tool_name`, `parameter_digest`, `tier`, `target_plane`) with `rpIdHash`, `UP`/`UV` flags, and monotonic `signCount` clone/replay protection — live inside `/console` via Web Crypto `ES256` Passkey enrollment (`trajectory-gap relay --require-passkey`).
3. **Live Stdio JSON-RPC 2.0 MCP Proxy & Hash-Chained Memory Rollback Vault (`mcp_proxy.py`, `memory_vault.py`)**:
   Performs live stdio `initialize` + `tools/list` introspection (`trajectory-gap inspect` / `proxy`), blocks tainted Context → Memory promotions, traces multi-namespace transitive taint via BFS, rolls back atomically to verified clean hash-chained checkpoints, and signs 72-hour IR bundles (`trajectory-gap vault-demo`).
4. **Empirical Official MCP Registry Auditor & PyPI OIDC Trusted Publishing (`scripts/audit_mcp_registry.py`, `publish.yml`)**:
   Across our live `N = 100` deduplicated unique-server snapshot ([`reports/MCP_REGISTRY_AUDIT.md`](reports/MCP_REGISTRY_AUDIT.md)): **100.0% (`100/100`, 95% CI `96.3%–100.0%`)** lacked cryptographic artifact/tool digest pins, **11.0% (`11/100`, 95% CI `6.3%–18.6%`)** requested ambient static env secrets or remote auth headers, and **2.0% (`2/100`, 95% CI `0.6%–7.0%`)** advertised high-privilege shell, database, or financial execution surfaces.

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

# 3. Run the automated Rogue $48,500 Wire + TOCTOU Swap + Replay interception simulation
./.venv/bin/python examples/live_rogue_wire_demo.py --auto-demo

# 4. Launch the interactive dark-mode Operator Approval Console for live demos
./.venv/bin/python examples/live_rogue_wire_demo.py --interactive
```

### Add `mcp.lock` Enforcement to Any GitHub Repository

```yaml
- name: Verify MCP Supply-Chain Lockfile
  uses: jdishongh3/trajectory-gap@v0.4.0
  with:
    config-path: "mcp.json"
    lockfile-path: "mcp.lock"
```

---

## Architecture Modules

| Module / Path | Role |
| :--- | :--- |
| `src/trajectory_gap/http_mcp_proxy.py` | **Streamable-HTTP/SSE Edge MCP Proxy**: Inline remote MCP rug-pull blocker, kill-switch API, `/metrics`, and `/api/v1/traces` lineage. |
| `src/trajectory_gap/passkey_auth.py` | **WebAuthn FIDO2 / NIST P-256 Verifier**: Zero-dep `ES256` asymmetric step-up signature, `rpIdHash`, `UP`/`UV`, and monotonic `signCount` verifier. |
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
