---
name: trajectorygate-startup
description: Architect, test, audit, demo, and deploy the TrajectoryGate (trajectory-gap v0.2.0) open-core AI security startup repository, mcp.lock CLI, Out-of-Band Tier-3 Commit Authority Console, and Official MCP Registry empirical scanner.
---

# TrajectoryGate Startup Engineering & GTM Skill

## Architectural Guardrails (Practice What We Preach)
1. **Review-Driven Autonomy Only:** Never enable global Turbo / "Always Proceed" mode outside disposable containers. Always pause for explicit human confirmation before `git push`, sending external emails, or posting to Hacker News / social platforms.
2. **Isolated Python Environment:** On Kali Linux / Debian (PEP 668), always run tests and CLI commands through `./.venv/bin/python` and `./.venv/bin/trajectory-gap` (created with `python3 -m venv --system-site-packages .venv`).
3. **Zero Bytecode Pollution:** Keep `__pycache__` out of git commits and verify `python -m unittest discover -s tests -v` passes 100% before any commit.

## Key Commands
- **Run all 14+ unit tests:** `PYTHONPATH=src ./.venv/bin/python -m unittest discover -s tests -v`
- **Generate & verify `mcp.lock`:**
  - `./.venv/bin/trajectory-gap lock --config examples/sample_mcp.json --output examples/sample_mcp.lock`
  - `./.venv/bin/trajectory-gap verify --config examples/sample_mcp.json --lockfile examples/sample_mcp.lock`
- **Run automated Rogue Wire + TOCTOU Commit Relay verification:**
  - `./.venv/bin/python examples/live_rogue_wire_demo.py --auto-demo`
- **Launch interactive Operator Console for 90-second Loom demo:**
  - `./.venv/bin/python examples/live_rogue_wire_demo.py --interactive --port 8787`
  - Open `http://127.0.0.1:8787/console` in the Antigravity Browser subagent.
- **Run live 100-server Official MCP Registry empirical audit:**
  - `./.venv/bin/python scripts/audit_mcp_registry.py --limit 100 --out-dir reports`
- **Repository & Live Portfolio:**
  - GitHub: `https://github.com/jdishongh3/trajectory-gap`
  - GitHub Pages: `https://jdishongh3.github.io/trajectory-gap/`
