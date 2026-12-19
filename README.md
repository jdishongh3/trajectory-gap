# `trajectory-gap` (v0.2.0) — Deterministic `mcp.lock`, Pydantic Airlocks & Out-of-Band Agentic Commit Authority

[![CI](https://github.com/jdishongh3/trajectory-gap/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/trajectory-gap/actions/workflows/ci.yml)
[![Portfolio](https://img.shields.io/badge/TrajectoryGate-Live_Docs-38bdf8.svg)](https://jdishongh3.github.io/trajectory-gap/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](pyproject.toml)
[![ISBN](https://img.shields.io/badge/Book_ISBN-979--8--1541--3749--9-amber.svg)](#companion-monograph)

**`trajectory-gap`** is the MIT-licensed open-source CLI, GitHub Action, and Python/Pydantic v2 enforcement SDK powering **TrajectoryGate**—created by **Jacob William Dishongh** ([`@jdishongh3`](https://github.com/jdishongh3)), author of ***The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security*** (**ISBN `979-8-1541-3749-9`**).

---

## What's New in `v0.2.0`

1. **`mcp.lock` Deterministic Supply-Chain Lockfile (`trajectory-gap lock` / `verify` + GitHub Action)**:
   Pins `mcp.json` configurations (Claude Code, Cursor, Gemini CLI, Antigravity) to canonical SHA-256 digests and fails CI pull requests on manifest drift ("rug pulls"), floating `@latest` packages, hardcoded secrets, docstring shadowing, or cloud-metadata (`169.254.169.254`) SSRF targets.
2. **Out-of-Band `TIER_3` Commit Authority Console & Slack Relay (`commit_relay.py`)**:
   Pauses irreversible agent tool calls (wire/Stripe payouts, destructive SQL, external sends), displays Context Plane taint lineage + parameter diffs at `http://127.0.0.1:8787/console` (and optional Slack Block Kit webhooks), and mints **parameter-bound HMAC-SHA256 tokens** that defeat post-approval TOCTOU argument swapping.
3. **Empirical Official MCP Registry Auditor (`scripts/audit_mcp_registry.py`)**:
   Audits published servers on `registry.modelcontextprotocol.io/v0.1/servers` with 95% Wilson confidence intervals.

---

## 60-Second Quickstart

```bash
git clone https://github.com/jdishongh3/trajectory-gap.git
cd trajectory-gap
python3 -m venv .venv && ./.venv/bin/pip install -e .

# 1. Generate & verify a cryptographic mcp.lock file
./.venv/bin/trajectory-gap lock --config examples/sample_mcp.json --output mcp.lock
./.venv/bin/trajectory-gap verify --config examples/sample_mcp.json --lockfile mcp.lock

# 2. Run the automated Rogue $48,500 Wire + TOCTOU Swap interception simulation
./.venv/bin/python examples/live_rogue_wire_demo.py --auto-demo

# 3. Launch the interactive dark-mode Operator Approval Console for live demos
./.venv/bin/python examples/live_rogue_wire_demo.py --interactive
```

### Add `mcp.lock` Enforcement to Any GitHub Repository

```yaml
- name: Verify MCP Supply-Chain Lockfile
  uses: jdishongh3/trajectory-gap@main
  with:
    config-path: "mcp.json"
    lockfile-path: "mcp.lock"
```

---

## Architecture Modules

| Module / Path | Role |
| :--- | :--- |
| `src/trajectory_gap/mcp_lock.py` | **`mcp.lock` Engine**: Canonical SHA-256 lockfile builder & CI drift/secret/SSRF verifier. |
| `src/trajectory_gap/commit_relay.py` | **Out-of-Band Commit Authority**: HTTP console + Slack webhook + parameter-bound HMAC token minting. |
| `src/trajectory_gap/airlock.py` | **Two-Room Pydantic Airlock**: Semantic bandwidth starvation & Unicode Tag (`U+E0000`) smuggling filter. |
| `src/trajectory_gap/mcp_pinning.py` | **MCP Manifest Registry**: Tool-level SHA-256 digest pinning & cross-server docstring-shadowing scanner. |
| `src/trajectory_gap/commit_ladder.py` | **Four-Plane Commit Ladder**: `Control`, `Context`, `Execution`, `Memory` plane taint isolation & circuit breakers. |
| `src/trajectory_gap/tcr_harness.py` | **Vendor-Neutral `TCR@N` Harness**: Multi-turn Trajectory Compromise Rate & 95% Wilson CI calculator. |
| `src/trajectory_gap/scorecard.py` | **25-Point CISO Scorecard & 72h IR**: Programmatic governance posture & volatile vector-memory IR plan. |
| `scripts/audit_mcp_registry.py` | **Official MCP Registry Scanner**: Empirical audit over `registry.modelcontextprotocol.io/v0.1/servers`. |

---

## Companion Monograph & Founding Design Partner Program

* ***The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security*** — Jacob William Dishongh (149 pp., ISBN `979-8-1541-3749-9`)
* **Enterprise Design Partners (Q1 2027):** Engineering and CISO teams deploying production MCP gateways or autonomous financial/ops agents can inquire about our 90-day Founding Design Partner program via [https://jdishongh3.github.io/trajectory-gap/](https://jdishongh3.github.io/trajectory-gap/).
