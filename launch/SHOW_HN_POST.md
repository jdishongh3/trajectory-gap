# Hacker News `Show HN` Launch Kit — TrajectoryGate (`trajectory-gap v0.2.1`)

## Title (Under 80 Characters)
`Show HN: Trajectory-Gap – mcp.lock SHA-256 lockfiles and Tier-3 commit gates`

## Post Text / First Founder Comment

Hi HN — I'm Jacob (`@jdishongh3`), an adversarial systems researcher and author of *The Trajectory Gap* (ISBN 979-8-1541-3749-9).

Over the last few months watching teams wire Claude Code, Cursor, Gemini CLI, and internal agents into third-party Model Context Protocol (MCP) servers, two structural failure modes kept repeating:

1. **MCP configurations have no `package-lock.json` equivalent.** Most developer and production `mcp.json` files invoke `npx -y some-mcp-server@latest` or point at mutable remote SSE/HTTP URLs while passing static ambient `API_KEY` environment variables or `Authorization` headers. We ran `scripts/audit_mcp_registry.py` against `N = 100` deduplicated unique latest servers in the Official MCP Registry (`registry.modelcontextprotocol.io/v0.1/servers`): **100.0% (`100 / 100`, 95% Wilson CI `96.3% – 100.0%`) lacked a cryptographic artifact or tool-manifest SHA-256 digest pin**, **11.0% (`11 / 100`, 95% Wilson CI `6.3% – 18.6%`) requested ambient static env secrets or remote auth headers**, **2.0% (`2 / 100`, 95% Wilson CI `0.6% – 7.0%`) advertised high-privilege shell, database, or financial execution surfaces**, and **0.0% (`0 / 100`, 95% Wilson CI `0.0% – 3.7%`)** declared floating `latest` versions or non-TLS remote endpoints in the audited `v0.1` catalog sample — see `reports/MCP_REGISTRY_AUDIT.md` in the repo for the full reproducibility script and sample flagged servers. Registry listings verify namespace ownership, not artifact immutability or runtime privilege bounds.
2. **Single-turn prompt filters collapse over multi-turn trajectories.** Even when Turn 1 passes a text classifier, untrusted Context Plane data (inbound PDFs, GitHub issues, RAG chunks, CSVs) gradually shifts agent state across Turns 4–12 (`TCR@N - TCR@1`), eventually triggering an irreversible Execution Plane tool call or poisoning persistent vector memory.

So I open-sourced **`trajectory-gap` (`v0.2.1`, MIT)** — a lightweight Python + Pydantic v2 toolkit with zero heavy framework lock-in:

- **`trajectory-gap lock` & `verify` (+ GitHub Action)**: Generates a deterministic SHA-256 `mcp.lock` file from `mcp.json` (pinning args, env/header value hashes, `cwd`, `autoApprove`, and tool schemas) and fails PRs on manifest drift ("rug pulls"), floating `@latest`/range versions, hardcoded secrets, dangerous env overrides (`NODE_OPTIONS`/`LD_PRELOAD`), cross-server docstring shadowing, or cloud-metadata/IPv6-mapped (`169.254.169.254`, `::ffff:100.100.100.200`) SSRF endpoints.
- **Two-Room Pydantic Airlocks (`airlock.py`)**: Enforces semantic bandwidth starvation (extracting strict enums/scalars in an unprivileged Room-1 parser, stripping unlisted free-text fields, and rejecting `U+E0000` Unicode Tags, BiDi overrides, and zero-width `Cf` smuggling before Room-2 execution).
- **Out-of-Band Tier-3 Commit Relay (`commit_relay.py` + `examples/live_rogue_wire_demo.py`)**: Freezes irreversible `TIER_3` calls (e.g., a `$48,500` Stripe payout triggered by an indirect injection in a vendor PDF), displays the taint lineage and parameter diff in a local CSP/CSRF-hardened web console (`http://127.0.0.1:8787/console`) or HTTPS Slack webhook, and mints a **single-use, parameter-bound HMAC-SHA256 token** that rejects post-approval TOCTOU argument swaps and token replays.
- **Vendor-neutral `TCR@N` statistical harness (`tcr_harness.py`)**: Computes multi-turn Trajectory Compromise Rates with 95% Wilson score confidence intervals.

Repo & quickstart: https://github.com/jdishongh3/trajectory-gap  
Docs & architecture overview: https://jdishongh3.github.io/trajectory-gap/

Would love critical feedback from anyone running MCP gateways or multi-step agents in production—especially around what `mcp.lock` should capture during live `tools/list` handshakes.
