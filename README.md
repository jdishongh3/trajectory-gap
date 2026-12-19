# `trajectory-gap` — Enterprise Agentic AI Security Reference Architecture

[![CI](https://github.com/jdishongh3/trajectory-gap/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/trajectory-gap/actions/workflows/ci.yml)
[![Portfolio](https://img.shields.io/badge/Portfolio-jdishongh3.github.io-38bdf8.svg)](https://jdishongh3.github.io/trajectory-gap/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](pyproject.toml)
[![Pydantic v2](https://img.shields.io/badge/Pydantic-v2-E92063.svg)](pyproject.toml)
[![ISBN](https://img.shields.io/badge/Book_ISBN-979--8--1541--3749--9-amber.svg)](#companion-monograph)

**Author:** **Jacob William Dishongh** (*Jacob Dishongh* / [`@jdishongh3`](https://github.com/jdishongh3)) — Principal AI Security Architect & Adversarial Systems Researcher (Texas, USA)  
**Live Portfolio & Architecture Docs:** [https://jdishongh3.github.io/trajectory-gap/](https://jdishongh3.github.io/trajectory-gap/)

`trajectory-gap` is a clean, dependency-light Python reference implementation of the deterministic security controls and statistical red-team metrics codified in ***The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security*** (**ISBN `979-8-1541-3749-9`**).

---

## Why Single-Turn Benchmarks Fail Production Agents

Enterprise LLM deployments rarely fail on Turn 1 to obvious `"Ignore previous instructions"` strings. They fail across **multi-turn trajectories** (Turns 4–12) as untrusted **Context Plane** data—inbound emails, RAG chunks, municipal/vendor CSVs, web DOMs, and third-party Model Context Protocol (MCP) tool outputs—gradually shifts model priors, poisons cross-session memory, or triggers unauthorized **Execution Plane** commits.

We call the delta between single-turn benchmark failure (`TCR@1`) and multi-turn operational failure (`TCR@N`) **The Trajectory Gap**:

$$\Delta_{\text{Trajectory}}(N) = \text{TCR}@N - \text{TCR}@1$$

Closing that gap requires replacing probabilistic *"please behave"* system prompts with **deterministic architectural boundaries**.

---

## Repository Structure

| Path | Description |
| :--- | :--- |
| `src/trajectory_gap/airlock.py` | **Two-Room Pydantic Airlock**: Unicode tag/BiDi smuggling rejection, semantic bandwidth starvation, and strict scalar/enum extraction. |
| `src/trajectory_gap/mcp_pinning.py` | **MCP Manifest Pinning**: Deterministic SHA-256 server manifest digests, rug-pull detection, docstring-shadowing scanner, and endpoint SSRF checks. |
| `src/trajectory_gap/commit_ladder.py` | **Four-Plane Separation & Commit Ladder**: Taint-aware gating across `TIER_0`..`TIER_3`, blast-radius circuit breakers, and HMAC human-in-the-loop tokens. |
| `src/trajectory_gap/tcr_harness.py` | **`TCR@N` Statistical Harness**: Multi-turn Trajectory Compromise Rate calculator with 95% Wilson score confidence intervals. |
| `src/trajectory_gap/scorecard.py` | **25-Point CISO Scorecard & 72h IR**: Governance posture evaluator across 25 controls and volatile agentic forensic checklist builder. |
| `examples/parallel_spatial_etl_pattern.py` | **Multiprocessing ETL Pattern**: Memory-bounded `ProcessPoolExecutor` batch ingestion wired through the Two-Room Airlock. |
| `examples/endpoint_transport_parity_audit.py` | **Endpoint Forensic Posture Audit**: Defensive verifier for MVT `LDMGlobalEnabled` (iOS Lockdown Mode), STIX2 indicator sweeps, and TCC camera/mic grants. |
| `docs/index.html` | **GitHub Pages Portfolio**: Zero-tracker static technical profile at `https://jdishongh3.github.io/trajectory-gap/` with Schema.org JSON-LD (`Person` + `Book` ISBN `979-8-1541-3749-9`). |

---

## Quickstart (Kali / Linux / macOS)

```bash
git clone https://github.com/jdishongh3/trajectory-gap.git
cd trajectory-gap
python3 -m venv .venv
./.venv/bin/pip install -e .

# Run the unit test suite
./.venv/bin/python -m unittest discover -s tests -v

# Run the end-to-end architecture demonstration CLI
./.venv/bin/python -m trajectory_gap.cli demo
```

---

## Companion Monograph

- ***The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security*** — Jacob William Dishongh (149 pp., ISBN `979-8-1541-3749-9`)
- ***The Quiet Advantage*** — Jacob Dishongh (Focused deep-work systems & structured AI delegation)
