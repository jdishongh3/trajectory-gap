# /ship-startup — Build, Verify, Audit & Publish TrajectoryGate v0.2.0

Transform `trajectory-gap` into the complete TrajectoryGate v0.2.0 open-core startup release, run the live 100-server Official MCP Registry audit, verify all unit tests and simulations, and push to `github.com/jdishongh3/trajectory-gap` (with human confirmation before pushing).

## Steps

1. **Bootstrap Virtual Environment & Dependencies**
   - Ensure `.venv` exists (`python3 -m venv --system-site-packages .venv`) and `pydantic>=2.5,<3.0` is installed (`./.venv/bin/pip install -e .`).

2. **Run Complete Unit Test & Simulation Gate**
   - Run `PYTHONPATH=src ./.venv/bin/python -m unittest discover -s tests -v` and confirm all unit tests pass.
   - Run `PYTHONPATH=src ./.venv/bin/python -m trajectory_gap.cli verify --config examples/sample_mcp.json --lockfile examples/sample_mcp.lock`.
   - Run `PYTHONPATH=src ./.venv/bin/python examples/live_rogue_wire_demo.py --auto-demo` and confirm `rogue_wire_blocked`, `toctou_parameter_swap_blocked`, and `exact_approved_commit_allowed` are all `true`.

3. **Execute Live 100-Server Official MCP Registry Audit**
   - Run `./.venv/bin/python scripts/audit_mcp_registry.py --limit 100 --out-dir reports`.
   - Read `reports/MCP_REGISTRY_AUDIT.md` and insert the exact empirical percentages and 95% Wilson confidence intervals into `launch/SHOW_HN_POST.md` so the Show HN post cites real live numbers.

4. **Stage Release Commit & Request Human Push Confirmation**
   - Run `git status` and `git diff --stat` to show all new `v0.2.0` files (`mcp_lock.py`, `commit_relay.py`, `action.yml`, `scripts/audit_mcp_registry.py`, `reports/`, `commercial/`, `launch/`, `docs/index.html`, `.agent/`).
   - Commit locally as `Jacob William Dishongh <jdishongh3@users.noreply.github.com>` with message: `Release v0.2.0: TrajectoryGate mcp.lock CLI, GitHub Action, Commit Relay & MCP Registry Audit`.
   - Ask the user for confirmation before executing `git push origin main` and tagging `v0.2.0`.
