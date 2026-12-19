# /audit-mcp-100 — Refresh Official MCP Registry Empirical Supply-Chain Benchmark

Query `https://registry.modelcontextprotocol.io/v0.1/servers` for 100 active MCP servers, compute 95% Wilson confidence bounds across 5 supply-chain risk vectors, and update the Markdown report and Show HN launch post.

## Steps

1. **Run Registry Scanner**
   - Execute `./.venv/bin/python scripts/audit_mcp_registry.py --limit 100 --out-dir reports`.
2. **Summarize Empirical Table**
   - Read `reports/mcp_registry_audit.json` and print the 5 headline percentages and 95% Wilson confidence intervals in chat.
3. **Sync Launch Copy**
   - Update `launch/SHOW_HN_POST.md` with a compact 5-bullet empirical findings block ready for Hacker News, LinkedIn, and CISO cold outreach.
