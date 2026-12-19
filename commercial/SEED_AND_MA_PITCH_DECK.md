# TrajectoryGate — 10-Slide Seed VC & Strategic Acquirer Deck Blueprint

## Slide 1 — Category & Hook
- **Title:** **TrajectoryGate** — Deterministic Supply-Chain Lockfiles & Out-of-Band Commit Authority for Enterprise AI Agents.
- **One-Liner:** *Duo Security + `package-lock.json` for every irreversible action an AI agent takes.*
- **Proof Live Today:** Open-source `trajectory-gap v0.2.0` (https://github.com/jdishongh3/trajectory-gap) + 149-page published doctrine (*The Trajectory Gap*, ISBN `979-8-1541-3749-9`).

## Slide 2 — Why First-Gen "Prompt Firewalls" Failed
- Text classifiers try to guess whether Turn 1 looks malicious (`TCR@1`).
- Real enterprise compromises unfold across **Turns 4–15** (`TCR@N`) via indirect RAG/PDF/CSV context poisoning, cross-server MCP docstring shadowing, and silent upstream MCP tool mutations ("rug pulls").
- When an agent holds ambient static API keys (`God-Agent` antipattern), a single drifted trajectory executes irreversible wire payouts, data exfiltration, or persistent memory poisoning.

## Slide 3 — Empirical Market Proof (Official MCP Registry Audit)
- Live empirical scan (`scripts/audit_mcp_registry.py`) of published servers in `registry.modelcontextprotocol.io/v0.1/servers` demonstrates that discovery registries verify namespace ownership—not artifact immutability, digest pinning, or least-privilege credential scoping.
- Furthermore, OpenAI's March 2026 acquisition of `Promptfoo` and Snyk's acquisition of `Invariant Labs` left Fortune 500 CISOs without an independent, **provider-neutral** multi-turn CI evaluation and runtime commit-authority standard.

## Slide 4 — The Product: Open-Core Wedge + Enterprise Control Plane
1. **Bottom-Up OSS Wedge (MIT):** `trajectory-gap lock` (`mcp.lock` SHA-256 lockfile + GitHub Action), `@airlock` Two-Room Pydantic semantic bandwidth starvation, and vendor-neutral `TCR@N` pytest runner.
2. **Paid SaaS / VPC Control Plane:**
   - **Out-of-Band Passkey/Slack Commit Authority:** Freezes `TIER_3` actions, shows taint lineage + parameter diffs, and mints parameter-bound tokens that defeat TOCTOU swaps.
   - **Global MCP Rug-Pull Threat Feed & Live Kill-Switch.**
   - **Memory Plane Snapshot, Taint Attribution & 72-Hour Forensic Rollback Vault.**

## Slide 5 — 90-Second Live Product Demo (`examples/live_rogue_wire_demo.py`)
- Poisoned vendor invoice PDF attempts to steer an AP agent into an unauthorized `$48,500` IBAN payout.
- `CommitLadderGate` freezes execution, surfaces `TAINTED: CONTEXT_PLANE -> EXECUTION_PLANE` in the Operator Console + Slack, blocks the rogue wire, and later defeats a `$1,250 -> $12,500` post-approval TOCTOU parameter swap via SHA-256 digest binding.

## Slide 6 — Business Model & Land-and-Expand GTM
- **Step 1 (Developer Land):** Free GitHub Action (`uses: jdishongh3/trajectory-gap@main`) enters repos via DevSecOps engineers locking `mcp.json`.
- **Step 2 (Design Partner Pilot):** `$2,500/mo` 90-day Founding Design Partner pilot (5 Q1 2027 slots = `$150k` annualized pilot run-rate).
- **Step 3 (Enterprise Control Plane):** `$36k–$120k/yr` per enterprise based on protected MCP connectors and monthly `TIER_3` commit volume.

## Slide 7 — Competitive Landscape & M&A Comps (2025–2026)
- **Wave 1 Consolidation:** Prompt Security -> SentinelOne (~$180M), CalypsoAI -> F5 (~$180M), Lakera -> Check Point (~$300M), Invariant Labs -> Snyk (74 days post-OSS launch), Promptfoo -> OpenAI (Mar 2026), Crimson Ray -> Cisco/Splunk (Dec 2026, 6 months post-founding), Clutch Security -> Palo Alto Networks (Dec 2026).
- **Our Unclaimed Quadrant:** Deterministic **Execution-Plane Commit Authority + `mcp.lock` Supply-Chain Pinning + Volatile Memory Rollback**.

## Slide 8 — Natural Strategic Acquirer Fit
- **Identity & PAM (`CyberArk`, `Okta`, `1Password`, `Teleport`):** Extends human MFA/PAM directly to non-human `TIER_3` agent tool commits.
- **Edge & Observability (`Cloudflare`, `Datadog`):** Inline MCP gateway enforcement + taint-to-commit trace lineage.
- **Cyber Recovery (`Rubrik`, `Cohesity`, `CrowdStrike`):** Vector/Memory Plane taint rollback and 72-hour forensic preservation.

## Slide 9 — Founder Pedigree
- **Jacob William Dishongh** (Texas; UT Austin Economics & Government): 16+ years adversarial attribution, co-built a national Commercial Fire/Theft & electronic-tampering specialty unit from scratch, mobile/endpoint forensics researcher, high-core Python systems builder, and author of *The Trajectory Gap*.

## Slide 10 — The Ask & 12-Month Milestones
- ** Bootstrapped / Pre-Seed Target:** 5 Founding Design Partners (`$150k` annualized run-rate) + 1,500+ GitHub stars / CI installs -> **$1.0M–$1.5M Pre-Seed SAFE** (to add 1 Rust/Go proxy co-founder/principal engineer and ship WebAuthn Passkey mobile approvals + SOC 2 Type I).
