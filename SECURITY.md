# Security Policy & Responsible Research Scope

## Purpose & Dual-Use Safeguards

`trajectory-gap` (https://github.com/jdishongh3/trajectory-gap) provides **defensive reference primitives** and **statistical evaluation harnesses** accompanying *The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security* (ISBN `979-8-1541-3749-9`) by Jacob William Dishongh.

By design, this public repository **excludes**:
- Live adversarial prompt-elicitation corpora and model-specific jailbreak payloads
- Unpatched vendor or protocol vulnerability reproduction scripts
- Proprietary detection heuristics used in commercial engagements

The included `TCR@N` (`tcr_harness.py`) harness operates against synthetic multi-turn trajectory fixtures so enterprise red teams can plug in internal test suites behind their own access controls.

## Reporting a Vulnerability

If you discover a security defect or validation bypass in any defensive primitive in this repository (`airlock.py`, `mcp_pinning.py`, `commit_ladder.py`), please open a GitHub Security Advisory draft at `https://github.com/jdishongh3/trajectory-gap/security/advisories/new` rather than posting a public exploit issue.
