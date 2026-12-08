"""Centralized multi-repository web dashboard for DependencyImpact."""

from __future__ import annotations

import html
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from .analyzer import analyze_project
from .migrator import generate_migration_plan
from .models import CompatibilityReport


def collect_repositories_status(repo_paths: list[str | Path]) -> list[dict[str, Any]]:
    """Analyze multiple repositories and return unified status summaries for the dashboard."""
    summaries: list[dict[str, Any]] = []
    for rp in repo_paths:
        p = Path(rp).resolve()
        if not p.is_dir():
            continue
        report: CompatibilityReport = analyze_project(p, offline=True)
        plan = generate_migration_plan(report, project_root=p)
        summaries.append(
            {
                "name": p.name,
                "path": str(p),
                "status": report.compatibility_status,
                "risk_score": report.risk_score,
                "breaking_count": report.breaking_count,
                "warning_count": report.warning_count,
                "vulnerabilities": len(report.vulnerabilities),
                "upgrade_ready": report.breaking_count == 0 and len(report.vulnerabilities) == 0,
                "patch_count": len(plan.patches),
                "combined_diff": plan.combined_diff,
                "report": report.to_dict(),
            }
        )
    return summaries


def render_central_dashboard_html(summaries: list[dict[str, Any]]) -> str:
    """Render the centralized multi-repository HTML dashboard."""
    esc = html.escape
    rows = "".join(
        f"<tr>"
        f"<td><strong>{esc(s['name'])}</strong><br><small>{esc(s['path'])}</small></td>"
        f"<td>{esc(str(s['status']).upper())}</td>"
        f"<td>{s['risk_score']}/100</td>"
        f"<td>{s['breaking_count']}</td>"
        f"<td>{s['warning_count']}</td>"
        f"<td>{s['vulnerabilities']}</td>"
        f"<td>{'READY' if s['upgrade_ready'] else 'ACTION NEEDED'}</td>"
        f"<td>{s['patch_count']} patch(es)</td>"
        f"</tr>"
        for s in summaries
    ) or "<tr><td colspan='8'>No repositories registered.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>DependencyImpact Central Dashboard</title>
<style>
  body {{ font-family: system-ui, sans-serif; margin: 2rem; background: #0f172a; color: #e2e8f0; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; }}
  th, td {{ padding: 0.75rem; border-bottom: 1px solid #334155; text-align: left; }}
  th {{ background: #334155; }}
</style>
</head>
<body>
  <h1>DependencyImpact Multi-Repository Compatibility Dashboard</h1>
  <p>Repositories monitored: {len(summaries)} | API endpoint: <code>/api/repos</code></p>
  <table>
    <thead>
      <tr><th>Repository</th><th>CI Status</th><th>Risk</th><th>Breaking</th><th>Warnings</th><th>CVEs</th><th>Upgrade Readiness</th><th>Migration Patches</th></tr>
    </thead>
    <tbody>{rows}</tbody>
  </table>
</body>
</html>
"""


def create_dashboard_server(
    repo_paths: list[str | Path],
    host: str = "127.0.0.1",
    port: int = 8765,
) -> HTTPServer:
    """Create a lightweight HTTP dashboard server (call `.serve_forever()` to run)."""
    resolved = [Path(r).resolve() for r in repo_paths]

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            summaries = collect_repositories_status(resolved)
            if self.path == "/api/repos":
                body = json.dumps(summaries, indent=2).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            body = render_central_dashboard_html(summaries).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    return HTTPServer((host, port), _Handler)
