# `trajectory-gap` (v0.3.0) — Deterministic `mcp.lock`, Live MCP Proxy, Commit Authority & Memory Rollback Vault

[![CI](https://github.com/jdishongh3/trajectory-gap/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/trajectory-gap/actions/workflows/ci.yml)
[![Portfolio](https://img.shields.io/badge/TrajectoryGate-Live_Docs-38bdf8.svg)](https://jdishongh3.github.io/trajectory-gap/)
[![Pitch Deck](https://img.shields.io/badge/Seed_%26_M%26A-10--Slide_Deck-10b981.svg)](https://jdishongh3.github.io/trajectory-gap/deck.html)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](pyproject.toml)
[![ISBN](https://img.shields.io/badge/Book_ISBN-979--8--1541--3749--9-f59e0b.svg)](#companion-monograph--founding-design-partner-program)

**`trajectory-gap`** is the MIT-licensed open-source CLI, GitHub Action, and Python/Pydantic v2 enforcement SDK powering **TrajectoryGate**—created by **Jacob William Dishongh** ([`@jdishongh3`](https://github.com/jdishongh3)), author of ***The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security*** (**ISBN `979-8-1541-3749-9`**).

---

## What's New in `v0.3.0` (Live Runtime MCP Proxy + Hash-Chained Memory Rollback Vault)

1. **Live JSON-RPC 2.0 MCP `tools/list` Introspector & Inline Stdio Security Proxy (`mcp_proxy.py`, `trajectory-gap inspect` / `proxy`)**:
   Performs real MCP `initialize` + `tools/list` handshakes to compute and audit canonical `tools_sha256` digests, and runs transparently inline between Claude Code / Cursor / Gemini CLI and upstream stdio MCP servers — blocking mid-session MCP "rug pulls" (`-32001`), tripping a server kill-switch (`-32002`), rejecting covert Unicode arguments (`-32004`), and pausing `TIER_3` `tools/call` invocations for out-of-band human approval (`-32003`).
2. **Hash-Chained Memory Plane Snapshot & 72-Hour Forensic Rollback Vault (`memory_vault.py`, `trajectory-gap vault-demo`)**:
   Blocks tainted Context Plane promotions into persistent agent memory, propagates transitive parent-entry taint across namespaces, chains every point-in-time checkpoint via SHA-256, atomically rolls back to the last verified clean snapshot while preserving quarantined entries, and exports an HMAC-SHA256-signed 72-hour IR bundle.
3. **`mcp.lock` Deterministic Supply-Chain Lockfile & Out-of-Band `TIER_3` Commit Authority (`mcp_lock.py`, `commit_relay.py`)**:
   Pins `mcp.json` configurations (args, env/header value hashes, `cwd`, `autoApprove`, tool digests) in CI, freezes irreversible agent tool calls behind a CSP/CSRF-hardened Operator Console (`http://127.0.0.1:8787/console`) + HTTPS Slack webhook, and mints single-use, parameter-bound HMAC-SHA256 tokens defeating TOCTOU swaps and replays.
4. **Empirical Official MCP Registry Auditor (`scripts/audit_mcp_registry.py`)**:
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
  uses: jdishongh3/trajectory-gap@v0.3.0
  with:
    config-path: "mcp.json"
    lockfile-path: "mcp.lock"
```

---

## Architecture Modules

| Module / Path | Role |
| :--- | :--- |
| `src/trajectory_gap/mcp_proxy.py` | **Live JSON-RPC 2.0 MCP Proxy & Introspector**: Real `tools/list` SHA-256 verification, mid-session rug-pull kill-switch & `TIER_3` call gating. |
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
