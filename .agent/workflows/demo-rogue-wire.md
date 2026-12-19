# /demo-rogue-wire — Launch Live 90-Second CISO & VC Commit Authority Demo

Start the TrajectoryGate Out-of-Band Tier-3 Commit Authority Server locally and open the dark-mode approval console in the Antigravity Browser subagent for live Loom recording or investor walkthroughs.

## Steps

1. **Verify Headless Cryptographic Enforcement First**
   - Run `PYTHONPATH=src ./.venv/bin/python examples/live_rogue_wire_demo.py --auto-demo` to confirm HMAC minting and TOCTOU parameter-swap blocking are healthy.

2. **Start Interactive Commit Authority Console in Background**
   - Launch `PYTHONPATH=src ./.venv/bin/python examples/live_rogue_wire_demo.py --interactive --port 8787` as a background terminal process.
   - Wait 1 second and verify `curl -s http://127.0.0.1:8787/api/v1/proposals` returns 3 staged proposals (`commit-rogue-48500`, `commit-prod-drop-idx`, and `commit-legit-1250`).

3. **Open Operator Console in Browser**
   - Open `http://127.0.0.1:8787/console` in the Antigravity Browser subagent (or system browser).
   - Present a concise 4-bullet talking-track in chat so the founder can narrate:
     1. The `$48,500` tainted IBAN wire injected via a poisoned vendor PDF (`Block & Quarantine Commit`),
     2. The tainted `DROP TABLE audit_trajectory_logs` DDL injected via a GitHub Issue (`Block`),
     3. The clean `$1,250` Two-Room Airlock verified payout (`Approve & Mint Parameter-Bound HMAC`),
     4. Why post-approval TOCTOU argument tampering fails SHA-256 `parameter_digest` verification.
