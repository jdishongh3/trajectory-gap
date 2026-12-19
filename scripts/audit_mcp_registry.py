#!/usr/bin/env python3
"""
Empirical Official MCP Registry Supply-Chain & Boundary Auditor (`registry.modelcontextprotocol.io`).

Queries `GET https://registry.modelcontextprotocol.io/v0.1/servers` (with cursor pagination) up to
`--limit 100` active servers, evaluates five structural supply-chain and agent-boundary risk signals,
computes 95% Wilson score confidence intervals, and generates:
  - reports/mcp_registry_audit.json
  - reports/MCP_REGISTRY_AUDIT.md

Supports `--offline-fixture` for deterministic unit testing in air-gapped CI sandboxes.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from trajectory_gap.mcp_pinning import audit_endpoint_ssrf
from trajectory_gap.tcr_harness import wilson_confidence_interval

OFFICIAL_REGISTRY_V01 = "https://registry.modelcontextprotocol.io/v0.1/servers"
_SECRET_ENV_RE = re.compile(
    r"(?i)(API[_-]?KEY|SECRET|TOKEN|PASSWORD|PRIVATE[_-]?KEY|CREDENTIAL|PAT|BEARER|AUTH)"
)
_HIGH_PRIV_DESC_RE = re.compile(
    r"(?i)\b(shell|bash|terminal|execute\s+command|sql|database\s+write|delete|transfer|payment|payout|admin)\b"
)
_FLOATING_VERSION_RE = re.compile(
    r"^(?:latest|next|canary|nightly|main|master|head|dev|unversioned|\*|x|[\^~><=].*|\d+\.(?:x|\*)(?:\.(?:x|\*))?)$",
    re.IGNORECASE,
)


def _is_floating_version(version_str: str) -> bool:
    cleaned = version_str.strip()
    if not cleaned:
        return True
    return bool(_FLOATING_VERSION_RE.match(cleaned))


def fetch_official_registry_servers(target_count: int = 100) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    cursor: str | None = None
    max_pages = 30
    pages_fetched = 0

    while len(collected) < target_count and pages_fetched < max_pages:
        pages_fetched += 1
        params: dict[str, str] = {"limit": "100"}
        if cursor:
            params["cursor"] = cursor
        url = f"{OFFICIAL_REGISTRY_V01}?{urllib.parse.urlencode(params)}"
        req = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json, application/problem+json",
                "User-Agent": "TrajectoryGate-MCP-Audit/0.6.0",
            },
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            payload = json.loads(resp.read().decode("utf-8"))

        raw_items = payload.get("servers") or []
        if not raw_items:
            break

        for entry in raw_items:
            # v0.1 wraps server record in {"server": {...}, "_meta": {...}} or flat dict
            srv = entry.get("server") if isinstance(entry.get("server"), dict) else entry
            meta_block = entry.get("_meta") if isinstance(entry.get("_meta"), dict) else {}
            official_meta = meta_block.get("io.modelcontextprotocol.registry/official")
            if isinstance(official_meta, dict):
                if official_meta.get("isLatest") is False:
                    continue
                if str(official_meta.get("status") or "").lower() == "deleted":
                    continue

            status = str(srv.get("status") or "active").lower()
            if status == "deleted":
                continue

            canonical_name = str(srv.get("name") or srv.get("id") or "").strip().lower()
            if canonical_name:
                if canonical_name in seen_names:
                    continue
                seen_names.add(canonical_name)

            collected.append(srv)
            if len(collected) >= target_count:
                break

        meta = payload.get("metadata") or {}
        cursor = meta.get("nextCursor") or meta.get("next_cursor")
        if not cursor:
            break

    return collected


def build_offline_fixture_servers(count: int = 20) -> list[dict[str, Any]]:
    fixtures: list[dict[str, Any]] = []
    for idx in range(count):
        has_digest = idx % 5 == 0
        uses_http = idx % 10 == 1
        needs_secret = idx % 2 == 0
        high_priv = idx % 3 == 0
        floating_ver = idx % 4 == 0
        fixtures.append(
            {
                "name": f"io.example.fixture/server-{idx:02d}",
                "version": "latest" if floating_ver else f"1.{idx}.0",
                "description": (
                    "Executes shell and SQL database write workflows."
                    if high_priv
                    else "Read-only documentation lookup server."
                ),
                "packages": [
                    {
                        "registryType": "npm",
                        "identifier": f"@fixture/mcp-{idx:02d}",
                        "version": "latest" if floating_ver else f"1.{idx}.0",
                        "fileSha256": "a" * 64 if has_digest else None,
                        "environmentVariables": (
                            [{"name": "SERVICE_API_KEY", "isSecret": True}] if needs_secret else []
                        ),
                    }
                ],
                "remotes": (
                    [{"type": "streamable-http", "url": "http://127.0.0.1:8080/mcp"}]
                    if uses_http
                    else [{"type": "streamable-http", "url": f"https://mcp{idx}.example.com/sse"}]
                ),
            }
        )
    return fixtures


def analyze_registry_entries(servers: list[dict[str, Any]], source_label: str) -> dict[str, Any]:
    total = len(servers)
    if total == 0:
        raise ValueError("No MCP server entries available to audit")

    counts = {
        "missing_artifact_digest_pin": 0,
        "ambient_secret_env_required": 0,
        "floating_or_unpinned_version": 0,
        "unsafe_or_non_tls_remote_endpoint": 0,
        "high_privilege_execution_surface": 0,
    }
    flagged_examples: list[dict[str, Any]] = []

    for srv in servers:
        name = str(srv.get("name") or srv.get("id") or "unknown")
        version = str(srv.get("version") or "").strip()
        desc = str(srv.get("description") or "")
        packages = srv.get("packages") if isinstance(srv.get("packages"), list) else []
        remotes = srv.get("remotes") if isinstance(srv.get("remotes"), list) else []

        row_flags: list[str] = []

        # 1. Version pinning check (catches empty, latest, wildcards, and semver ranges)
        pkg_floating = any(
            _is_floating_version(str(p.get("version") or ""))
            or "@latest" in str(p.get("identifier") or "").lower()
            or ":latest" in str(p.get("identifier") or "").lower()
            for p in packages
            if isinstance(p, dict)
        )
        if _is_floating_version(version) or pkg_floating:
            counts["floating_or_unpinned_version"] += 1
            row_flags.append("floating_or_unpinned_version")

        # 2. Cryptographic digest pin presence in registry metadata
        has_any_sha = any(
            bool(p.get("fileSha256") or p.get("sha256") or p.get("digest"))
            for p in packages
            if isinstance(p, dict)
        )
        if not has_any_sha:
            counts["missing_artifact_digest_pin"] += 1
            row_flags.append("missing_artifact_digest_pin")

        # 3. Ambient static secret environment variables or remote auth headers requested
        env_names: list[str] = []
        for pkg in packages:
            if not isinstance(pkg, dict):
                continue
            for ev in pkg.get("environmentVariables") or pkg.get("env") or []:
                if isinstance(ev, dict):
                    ev_name = str(ev.get("name") or "")
                    if ev.get("isSecret") or _SECRET_ENV_RE.search(ev_name):
                        env_names.append(ev_name)
                elif isinstance(ev, str) and _SECRET_ENV_RE.search(ev):
                    env_names.append(ev)
        for rem in remotes:
            if not isinstance(rem, dict):
                continue
            for hdr in rem.get("headers") or []:
                if isinstance(hdr, dict):
                    h_name = str(hdr.get("name") or "")
                    if hdr.get("isSecret") or _SECRET_ENV_RE.search(h_name):
                        env_names.append(f"header:{h_name}")
                elif isinstance(hdr, str) and _SECRET_ENV_RE.search(hdr):
                    env_names.append(f"header:{hdr}")
        if env_names:
            counts["ambient_secret_env_required"] += 1
            row_flags.append(f"ambient_secret_env({','.join(sorted(set(env_names))[:3])})")

        # 4. Remote endpoint transport / SSRF check
        remote_issues: list[str] = []
        for rem in remotes:
            if isinstance(rem, dict) and rem.get("url"):
                remote_issues.extend(audit_endpoint_ssrf(str(rem["url"])))
        if remote_issues:
            counts["unsafe_or_non_tls_remote_endpoint"] += 1
            row_flags.append(remote_issues[0])

        # 5. High-privilege actuator surface in server description
        if _HIGH_PRIV_DESC_RE.search(desc):
            counts["high_privilege_execution_surface"] += 1
            row_flags.append("high_privilege_execution_surface")

        if len(flagged_examples) < 12 and row_flags:
            flagged_examples.append(
                {
                    "server_name": name,
                    "version": version or "unversioned",
                    "flags": row_flags,
                }
            )

    metrics: dict[str, Any] = {}
    for key, cnt in counts.items():
        ci_low, ci_high = wilson_confidence_interval(cnt, total)
        metrics[key] = {
            "count": cnt,
            "total": total,
            "rate_pct": round((cnt / total) * 100.0, 1),
            "wilson_95_ci_pct": [round(ci_low * 100.0, 1), round(ci_high * 100.0, 1)],
        }

    return {
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": source_label,
        "servers_audited": total,
        "metrics": metrics,
        "sample_flagged_entries": flagged_examples,
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    m = report["metrics"]
    n = report["servers_audited"]
    lines = [
        "# Empirical MCP Supply-Chain & Boundary Audit Report",
        "",
        f"- **Source Catalog:** `{report['source']}`",
        f"- **Servers Audited (`N`):** `{n}`",
        f"- **Generated (UTC):** `{report['generated_at_utc']}`",
        "- **Methodology:** Deterministic static metadata inspection + 95% Wilson score confidence intervals (`trajectory-gap v0.6.0`).",
        "",
        "## Summary Findings",
        "",
        "| Risk Vector | Count (`n / N`) | Observed Rate | 95% Wilson CI | Architectural Mitigation in `trajectory-gap` |",
        "| :--- | :---: | :---: | :---: | :--- |",
        f"| **Missing Cryptographic Artifact/Tool Digest Pin** | `{m['missing_artifact_digest_pin']['count']} / {n}` | **{m['missing_artifact_digest_pin']['rate_pct']}%** | `{m['missing_artifact_digest_pin']['wilson_95_ci_pct'][0]}% – {m['missing_artifact_digest_pin']['wilson_95_ci_pct'][1]}%` | `trajectory-gap lock` (`mcp.lock` SHA-256 pinning) |",
        f"| **Ambient Static Secret / Auth Header Requested** | `{m['ambient_secret_env_required']['count']} / {n}` | **{m['ambient_secret_env_required']['rate_pct']}%** | `{m['ambient_secret_env_required']['wilson_95_ci_pct'][0]}% – {m['ambient_secret_env_required']['wilson_95_ci_pct'][1]}%` | Plane separation + out-of-band `CommitRelayStore` |",
        f"| **High-Privilege Shell / DB / Financial Surface** | `{m['high_privilege_execution_surface']['count']} / {n}` | **{m['high_privilege_execution_surface']['rate_pct']}%** | `{m['high_privilege_execution_surface']['wilson_95_ci_pct'][0]}% – {m['high_privilege_execution_surface']['wilson_95_ci_pct'][1]}%` | Four-Tier `CommitLadderGate` + HMAC step-up tokens |",
        f"| **Floating or Unpinned Version (`latest` / range / missing)** | `{m['floating_or_unpinned_version']['count']} / {n}` | **{m['floating_or_unpinned_version']['rate_pct']}%** | `{m['floating_or_unpinned_version']['wilson_95_ci_pct'][0]}% – {m['floating_or_unpinned_version']['wilson_95_ci_pct'][1]}%` | `trajectory-gap verify` GitHub Action PR gate |",
        f"| **Non-TLS / Loopback / Metadata Remote Endpoint** | `{m['unsafe_or_non_tls_remote_endpoint']['count']} / {n}` | **{m['unsafe_or_non_tls_remote_endpoint']['rate_pct']}%** | `{m['unsafe_or_non_tls_remote_endpoint']['wilson_95_ci_pct'][0]}% – {m['unsafe_or_non_tls_remote_endpoint']['wilson_95_ci_pct'][1]}%` | `audit_endpoint_ssrf` cloud-metadata & TLS enforcement |",
        "",
    ]

    flagged = report.get("sample_flagged_entries") or []
    if flagged:
        lines.extend(
            [
                "## Sample Flagged Unique Servers",
                "",
                "| Server Name | Version | Triggered Risk Signals |",
                "| :--- | :---: | :--- |",
            ]
        )
        for item in flagged:
            s_name = str(item.get("server_name") or "unknown").replace("|", "\\|")
            s_ver = str(item.get("version") or "unversioned").replace("|", "\\|")
            s_flags = ", ".join(f"`{f}`" for f in item.get("flags") or [])
            lines.append(f"| `{s_name}` | `{s_ver}` | {s_flags} |")
        lines.append("")

    lines.extend(
        [
            "## Why `mcp.lock` + Out-of-Band Commit Gates Are Necessary",
            "",
            "MCP registries authenticate namespace ownership and host discovery metadata, not runtime tool-manifest immutability or least-privilege execution bounds. Without a committed `mcp.lock` SHA-256 digest and an out-of-band `TIER_3` commit gate, an upstream package update or indirect prompt-injection payload in the Context Plane can silently steer ambient credentials in the Execution Plane.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description="Audit Official MCP Registry servers.")
    ap.add_argument("--limit", type=int, default=100)
    ap.add_argument("--out-dir", default="reports")
    ap.add_argument("--offline-fixture", action="store_true")
    ap.add_argument(
        "--allow-offline-fallback",
        action="store_true",
        help="Allow falling back to deterministic offline fixtures if the live registry is unreachable.",
    )
    args = ap.parse_args()

    if args.limit < 1:
        print("Error: --limit must be >= 1", file=sys.stderr)
        sys.exit(2)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.offline_fixture:
        servers = build_offline_fixture_servers(count=args.limit)
        source = "offline-deterministic-fixture"
    else:
        try:
            servers = fetch_official_registry_servers(target_count=args.limit)
            source = f"{OFFICIAL_REGISTRY_V01} (deduplicated latest unique servers)"
        except Exception as exc:
            if not args.allow_offline_fallback:
                print(
                    f"Error: Live registry unreachable ({exc}). Pass --offline-fixture or --allow-offline-fallback to run offline.",
                    file=sys.stderr,
                )
                sys.exit(1)
            print(f"[Note] Live registry unreachable ({exc}); falling back to offline fixture.", file=sys.stderr)
            servers = build_offline_fixture_servers(count=args.limit)
            source = "offline-deterministic-fixture (fallback)"

    report = analyze_registry_entries(servers, source_label=source)
    json_path = out_dir / "mcp_registry_audit.json"
    md_path = out_dir / "MCP_REGISTRY_AUDIT.md"
    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown_report(report), encoding="utf-8")
    print(json.dumps({"servers_audited": report["servers_audited"], "json": str(json_path), "markdown": str(md_path)}, indent=2))


if __name__ == "__main__":
    main()
