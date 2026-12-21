# Hacker News `Show HN` Launch Kit — TrajectoryGate (`trajectory-gap v0.7.0`)

## Title (Under 80 Characters)
`Show HN: Trajectory-Gap – mcp.lock SHA-256 lockfiles and Tier-3 commit gates`

## Post Text / First Founder Comment

Hi HN — I'm Jacob (`@jdishongh3`), an adversarial systems researcher and author of *The Trajectory Gap* (ISBN 979-8-1541-3749-9).

Over the last few months watching teams wire Claude Code, Cursor, Gemini CLI, and internal agents into third-party Model Context Protocol (MCP) servers, two structural failure modes kept repeating:

1. **MCP configurations have no `package-lock.json` equivalent.** Most developer and production `mcp.json` files invoke `npx -y some-mcp-server@latest` or point at mutable remote SSE/HTTP URLs while passing static ambient `API_KEY` environment variables or `Authorization` headers. We ran `scripts/audit_mcp_registry.py` against `N = 100` deduplicated unique latest servers in the Official MCP Registry (`registry.modelcontextprotocol.io/v0.1/servers`): **100.0% (`100 / 100`, 95% Wilson CI `96.3% – 100.0%`) lacked a cryptographic artifact or tool-manifest SHA-256 digest pin**, **11.0% (`11 / 100`, 95% Wilson CI `6.3% – 18.6%`) requested ambient static env secrets or remote auth headers**, **2.0% (`2 / 100`, 95% Wilson CI `0.6% – 7.0%`) advertised high-privilege shell, database, or financial execution surfaces**, and **0.0% (`0 / 100`, 95% Wilson CI `0.0% – 3.7%`)** declared floating `latest` versions or non-TLS remote endpoints in the audited `v0.1` catalog sample — see `reports/MCP_REGISTRY_AUDIT.md` in the repo for the full reproducibility script and sample flagged servers. Registry listings verify namespace ownership, not artifact immutability or runtime privilege bounds.
2. **Single-turn prompt filters collapse over multi-turn trajectories.** Even when Turn 1 passes a text classifier, untrusted Context Plane data (inbound PDFs, GitHub issues, RAG chunks, CSVs) gradually shifts agent state across Turns 4–12 (`TCR@N - TCR@1`), eventually triggering an irreversible Execution Plane tool call or poisoning persistent vector memory.

So I open-sourced **`trajectory-gap` (`v0.7.0`, MIT)** — a lightweight Python + Pydantic v2 toolkit with zero heavy framework lock-in:

- **5-Line Drop-In Agent SDK & OpenAI / Anthropic Interceptors (`adapters.py`, `examples/live_sdk_adapter_demo.py`)**: Decorate any Python tool with `@guard.protect_tool(...)` or intercept raw OpenAI `tool_call` and Anthropic `tool_use` blocks (zero third-party SDK dependencies) to enforce Airlocks, Policy-as-Code, `k-of-n` Passkey Quorums, and TOCTOU-safe single-use execution in one call.
- **`trajectory-gap lock` & `verify --sarif-out` (+ SARIF 2.1.0 GitHub Action) + Stdio & Streamable-HTTP/SSE Edge MCP Proxies (`inspect`, `inspect-remote`, `proxy`, `http-proxy`)**: Generates a deterministic SHA-256 `mcp.lock` file from `mcp.json`, emits OASIS SARIF 2.1.0 alerts (`TG-MCP-001`..`TG-MCP-008`) straight into GitHub Code Scanning, performs live JSON-RPC 2.0 `tools/list` handshakes over both stdio and Streamable-HTTP/SSE, and runs transparently inline as a security proxy blocking mid-session MCP "rug pulls" (`-32001`), tripping instant kill-switches (`-32002` + `POST /admin/kill-switch`), exposing `/metrics` & `/api/v1/traces`, and failing PRs on floating versions, hardcoded secrets, `NODE_OPTIONS`/`LD_PRELOAD` overrides, docstring shadowing, or IPv6-mapped SSRF endpoints.
- **Two-Room Pydantic Airlocks (`airlock.py`)**: Enforces semantic bandwidth starvation (extracting strict enums/scalars in an unprivileged Room-1 parser, stripping unlisted free-text fields, and rejecting `U+E0000` Unicode Tags, BiDi overrides, and zero-width `Cf` smuggling before Room-2 execution).
- **Policy-as-Code, `k-of-n` Quorum FIDO2/WebAuthn P-256 Commit Relay, Signed Slack/PagerDuty Webhooks, SQLite WAL Ledger & SIEM/OTLP Export (`policy_engine.py`, `passkey_auth.py`, `webhook_dispatcher.py`, `commit_relay.py`, `audit_ledger.py`, `siem_exporter.py`)**: Evaluates SHA-256-pinned declarative policies (`DENY` destructive DDL, `2-of-N` Controller+CISO Passkey Quorum + Segregation of Duties on wires `>= $25,000`), dispatches SSRF-hardened HMAC-signed Slack Block Kit & PagerDuty v2 alerts with replay-protected callbacks (`POST /api/v1/webhooks/decision`), verifies zero-dependency CBOR/COSE hardware FIDO2 & Web Crypto NIST P-256 (`ES256`) assertions, persists state/consumed tokens/hash-chained events across restarts in SQLite WAL, and exports straight to Splunk CEF, MITRE ATLAS JSONL, and OpenTelemetry `OTLP/HTTP` JSON.
- **Hash-Chained Memory Plane Rollback Vault (`memory_vault.py`, `trajectory-gap vault-demo`)**: Blocks tainted Context Plane promotions into persistent agent memory, traces transitive parent-entry taint blast radius across namespaces, rolls back atomically to the last verified clean checkpoint, and exports an HMAC-signed 72-hour IR bundle.
- **Vendor-neutral `TCR@N` statistical harness (`tcr_harness.py`)**: Computes multi-turn Trajectory Compromise Rates with 95% Wilson score confidence intervals.

Repo & quickstart: https://github.com/jdishongh3/trajectory-gap  
Live Browser Security Lab (Web Crypto P-256 & SHA-256): https://jdishongh3.github.io/trajectory-gap/lab.html  
Docs & interactive 10-slide architecture deck: https://jdishongh3.github.io/trajectory-gap/

Would love critical feedback from anyone running MCP gateways or multi-step agents in production—especially around what `mcp.lock` should capture during live `tools/list` handshakes.
