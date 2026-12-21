# Hacker News `Show HN` Launch Kit — TrajectoryGate (`trajectory-gap v1.0.0 GA`)

## Title (Under 80 Characters)
`Show HN: Trajectory-Gap – mcp.lock SHA-256 lockfiles and Tier-3 commit gates`

## Post Text / First Founder Comment

Hi HN — I'm Jacob (`@jdishongh3`), an adversarial systems researcher and author of *The Trajectory Gap* (ISBN 979-8-1541-3749-9).

Over the last few months watching teams wire Claude Code, Cursor, Gemini CLI, and internal agents into third-party Model Context Protocol (MCP) servers, two structural failure modes kept repeating:

1. **MCP configurations have no `package-lock.json` equivalent.** Most developer and production `mcp.json` files invoke `npx -y some-mcp-server@latest` or point at mutable remote SSE/HTTP URLs while passing static ambient `API_KEY` environment variables or `Authorization` headers. We ran `scripts/audit_mcp_registry.py` against `N = 100` deduplicated unique latest servers in the Official MCP Registry (`registry.modelcontextprotocol.io/v0.1/servers`): **100.0% (`100 / 100`, 95% Wilson CI `96.3% – 100.0%`) lacked a cryptographic artifact or tool-manifest SHA-256 digest pin**, **11.0% (`11 / 100`, 95% Wilson CI `6.3% – 18.6%`) requested ambient static env secrets or remote auth headers**, **2.0% (`2 / 100`, 95% Wilson CI `0.6% – 7.0%`) advertised high-privilege shell, database, or financial execution surfaces**, and **0.0% (`0 / 100`, 95% Wilson CI `0.0% – 3.7%`)** declared floating `latest` versions or non-TLS remote endpoints in the audited `v0.1` catalog sample — see `reports/MCP_REGISTRY_AUDIT.md` in the repo for the full reproducibility script and sample flagged servers. Registry listings verify namespace ownership, not artifact immutability or runtime privilege bounds.
2. **Single-turn prompt filters collapse over multi-turn trajectories.** Even when Turn 1 passes a text classifier, untrusted Context Plane data (inbound PDFs, GitHub issues, RAG chunks, CSVs) gradually shifts agent state across Turns 4–12 (`TCR@N - TCR@1`), eventually triggering an irreversible Execution Plane tool call or poisoning persistent vector memory.

So I open-sourced **`trajectory-gap` (`v1.0.0 GA`, MIT)** — a zero-bloat Python + Pydantic v2 production security engine (verified with `trajectory-gap doctor` across 12 live cryptographic controls and Python 3.10–3.12 CI):

- **Sync/Async Drop-In Agent SDK & MCP Client Wrapper (`adapters.py`, `examples/live_sdk_adapter_demo.py`)**: Decorate sync/async tools (`@guard.protect_tool`, `@guard.protect_async_tool`), wrap `mcp` `ClientSession.call_tool` (`wrap_mcp_client_call`), or intercept OpenAI/Anthropic sync & async calls to enforce Airlocks, Policy-as-Code, `k-of-n` Passkey Quorums, and TOCTOU-safe single-use execution in one call.
- **P-256 SLSA v1.0 Attested `mcp.lock` + CycloneDX 1.6 AI-BOM + SARIF 2.1.0 GitHub Action + Stdio & Streamable-HTTP/SSE Edge MCP Proxies (`lock_attestation.py`, `bom_exporter.py`, `sarif_exporter.py`, `keygen`, `attest`, `bom`, `verify`, `proxy`, `http-proxy`)**: Generates deterministic SHA-256 `mcp.lock` files, signs them into OpenSSL-interoperable NIST P-256 DSSE / in-toto SLSA v1.0 attestations, emits CycloneDX 1.6 AI-BOM/CBOM JSON and OASIS SARIF 2.1.0 alerts (`TG-MCP-001`..`TG-MCP-008`) into GitHub Code Scanning, and proxies stdio + Streamable-HTTP/SSE MCP traffic blocking mid-session rug pulls (`-32001`).
- **Persistent SQLite WAL Multi-Tenant RBAC, Policy-as-Code, `k-of-n` Quorum FIDO2/WebAuthn P-256 Commit Relay, Signed Webhooks, Prometheus/Grafana & Hardened K8s Deployment (`tenant_rbac.py`, `policy_engine.py`, `passkey_auth.py`, `webhook_dispatcher.py`, `commit_relay.py`, `audit_ledger.py`, `siem_exporter.py`, `Dockerfile`, `deploy/`)**: Persists scoped `tgk_*` Bearer API keys across restarts (`key-issue` / `key-list` / `key-revoke`), enforces hard tenant isolation and anti-spoofing role checks, exposes `/healthz` + Prometheus `/metrics` with an importable Grafana dashboard and read-only rootfs Kubernetes Deployment, dispatches SSRF-hardened HMAC-signed Slack/PagerDuty alerts, and exports Splunk CEF, MITRE ATLAS JSONL, and OpenTelemetry `OTLP/HTTP`.
- **Hash-Chained Memory Plane Rollback Vault (`memory_vault.py`, `trajectory-gap vault-demo`)**: Blocks tainted Context Plane promotions into persistent agent memory, traces transitive parent-entry taint blast radius across namespaces, rolls back atomically to the last verified clean checkpoint, and exports an HMAC-signed 72-hour IR bundle.
- **Vendor-neutral `TCR@N` statistical harness (`tcr_harness.py`)**: Computes multi-turn Trajectory Compromise Rates with 95% Wilson score confidence intervals.

Repo & quickstart: https://github.com/jdishongh3/trajectory-gap  
Live Browser Security Lab (Web Crypto P-256 & SHA-256): https://jdishongh3.github.io/trajectory-gap/lab.html  
Docs & interactive 10-slide architecture deck: https://jdishongh3.github.io/trajectory-gap/

Would love critical feedback from anyone running MCP gateways or multi-step agents in production—especially around what `mcp.lock` should capture during live `tools/list` handshakes.
