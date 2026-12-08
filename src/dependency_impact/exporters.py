"""SARIF 2.1.0, JUnit XML, and interactive HTML dashboard exporters."""

from __future__ import annotations

import html
import json
import xml.etree.ElementTree as ET
from pathlib import Path

from .models import CompatibilityReport, Severity
from .visualizer import render_mermaid_impact_graph


def export_sarif(report: CompatibilityReport) -> str:
    """Export findings and vulnerabilities in SARIF 2.1.0 JSON format."""
    rules: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []

    def _sarif_level(sev: Severity) -> str:
        if sev in (Severity.BREAKING, Severity.CRITICAL, Severity.HIGH):
            return "error"
        if sev in (Severity.WARNING, Severity.MEDIUM):
            return "warning"
        return "note"

    for f in report.findings:
        rule_id = f"DEPIMPACT/{f.change_kind.value.upper()}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": f.change_kind.value,
                "shortDescription": {"text": f"Dependency API {f.change_kind.value}"},
                "helpUri": f.doc_url or f"https://pypi.org/project/{f.package}/",
            }
        results.append(
            {
                "ruleId": rule_id,
                "level": _sarif_level(f.severity),
                "message": {
                    "text": f"{f.description} Suggested fix: {f.suggested_fix}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
            }
        )

    for v in report.vulnerabilities:
        rule_id = f"CVE/{v.advisory_id}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": v.advisory_id,
                "shortDescription": {"text": v.summary or v.advisory_id},
            }
        results.append(
            {
                "ruleId": rule_id,
                "level": "error" if v.severity.upper() in ("CRITICAL", "HIGH") else "warning",
                "message": {
                    "text": f"{v.package}@{v.installed_version}: {v.summary} Fixed in: {', '.join(v.fixed_versions) or 'unknown'}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": "requirements.txt"},
                            "region": {"startLine": 1},
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "DependencyImpact",
                        "version": "1.0.0",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def export_junit_xml(report: CompatibilityReport) -> str:
    """Export compatibility and security findings as JUnit XML for CI systems."""
    total = max(1, len(report.findings) + len(report.vulnerabilities))
    failures = report.breaking_count + sum(
        1 for v in report.vulnerabilities if v.severity.upper() in ("CRITICAL", "HIGH")
    )

    suite = ET.Element(
        "testsuite",
        attrib={
            "name": "DependencyImpact",
            "tests": str(total),
            "failures": str(failures),
            "errors": "0",
        },
    )

    if not report.findings and not report.vulnerabilities:
        ET.SubElement(
            suite,
            "testcase",
            attrib={"classname": "dependency_impact", "name": "compatibility_check"},
        )
    else:
        for f in report.findings:
            tc = ET.SubElement(
                suite,
                "testcase",
                attrib={
                    "classname": f"{f.package}.{f.file_path}",
                    "name": f"{f.symbol}@{f.file_path}:{f.line}",
                },
            )
            if f.severity in (Severity.BREAKING, Severity.CRITICAL, Severity.HIGH):
                fail = ET.SubElement(
                    tc,
                    "failure",
                    attrib={"message": f.description, "type": f.change_kind.value},
                )
                fail.text = f"Function: {f.affected_function}\nSuggested fix: {f.suggested_fix}"

        for v in report.vulnerabilities:
            tc = ET.SubElement(
                suite,
                "testcase",
                attrib={
                    "classname": f"security.{v.package}",
                    "name": f"{v.advisory_id} ({v.package}=={v.installed_version})",
                },
            )
            if v.severity.upper() in ("CRITICAL", "HIGH"):
                fail = ET.SubElement(
                    tc,
                    "failure",
                    attrib={"message": v.summary, "type": v.severity},
                )
                fail.text = f"Fixed in: {', '.join(v.fixed_versions) or 'N/A'}"

    return '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(suite, encoding="unicode")


def export_interactive_dashboard_html(report: CompatibilityReport) -> str:
    """Generate a self-contained downloadable HTML dashboard with risk heatmap and graph."""
    esc = html.escape
    mermaid_src = render_mermaid_impact_graph(report)

    # Risk heatmap per file
    file_scores: dict[str, int] = {}
    for f in report.findings:
        pts = 25 if f.severity in (Severity.BREAKING, Severity.CRITICAL, Severity.HIGH) else 8
        file_scores[f.file_path] = file_scores.get(f.file_path, 0) + pts

    heatmap_cells = "".join(
        f"<div class='heat-cell' style='background:rgba(220,38,38,{min(0.9, 0.15 + score/100):.2f});'>"
        f"<strong>{esc(fp)}</strong><span>Risk {score}</span></div>"
        for fp, score in sorted(file_scores.items(), key=lambda x: -x[1])
    ) or "<p>No affected files in heatmap.</p>"

    vuln_rows = "".join(
        f"<tr><td><code>{esc(v.advisory_id)}</code></td><td><code>{esc(v.package)}</code></td>"
        f"<td>{esc(v.installed_version)}</td><td><span class='badge badge-{esc(v.severity.lower())}'>{esc(v.severity)}</span></td>"
        f"<td>{esc(', '.join(v.fixed_versions) or '-')}</td><td>{esc(v.summary)}</td></tr>"
        for v in report.vulnerabilities
    ) or "<tr><td colspan='6'>No known vulnerabilities detected.</td></tr>"

    finding_rows = "".join(
        f"<tr><td><span class='badge badge-{esc(f.severity.value)}'>{esc(f.severity.value)}</span></td>"
        f"<td><code>{esc(f.file_path)}:{f.line}</code></td>"
        f"<td><code>{esc(f.affected_function)}</code></td>"
        f"<td><code>{esc(f.symbol)}</code></td>"
        f"<td>{esc(f.suggested_fix)}</td></tr>"
        for f in report.findings
    ) or "<tr><td colspan='5'>No compatibility issues found.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>DependencyImpact Dashboard</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }}
  header {{ background: #1e293b; padding: 1.5rem 2rem; border-bottom: 1px solid #334155; display: flex; justify-content: space-between; align-items: center; }}
  main {{ max-width: 1200px; margin: 2rem auto; padding: 0 1.5rem; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 1rem; margin-bottom: 2rem; }}
  .kpi {{ background: #1e293b; padding: 1rem 1.25rem; border-radius: 10px; border: 1px solid #334155; }}
  .kpi h3 {{ margin: 0; font-size: 0.85rem; color: #94a3b8; text-transform: uppercase; }}
  .kpi p {{ margin: 0.4rem 0 0; font-size: 1.8rem; font-weight: 700; }}
  section {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 1.25rem; margin-bottom: 1.5rem; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 0.75rem; }}
  th, td {{ border-bottom: 1px solid #334155; padding: 0.6rem; text-align: left; font-size: 0.9rem; }}
  th {{ color: #94a3b8; }}
  .badge {{ padding: 0.15rem 0.55rem; border-radius: 999px; font-size: 0.75rem; font-weight: 700; text-transform: uppercase; }}
  .badge-breaking, .badge-critical, .badge-high {{ background: #7f1d1d; color: #fecaca; }}
  .badge-warning, .badge-medium {{ background: #78350f; color: #fde68a; }}
  .badge-info, .badge-low, .badge-compatible {{ background: #14532d; color: #bbf7d0; }}
  .heatmap {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 0.75rem; }}
  .heat-cell {{ padding: 0.75rem; border-radius: 8px; display: flex; justify-content: space-between; align-items: center; border: 1px solid #475569; }}
  pre {{ background: #020617; padding: 1rem; border-radius: 8px; overflow-x: auto; }}
  input {{ background: #0f172a; color: #e2e8f0; border: 1px solid #475569; padding: 0.45rem 0.75rem; border-radius: 6px; width: 260px; }}
</style>
</head>
<body>
<header>
  <div>
    <h1 style="margin:0;font-size:1.4rem;">DependencyImpact Interactive Dashboard</h1>
    <small style="color:#94a3b8;">{esc(report.project_root)} &bull; {esc(report.generated_at)}</small>
  </div>
  <span class="badge badge-{esc(report.compatibility_status)}">{esc(report.compatibility_status)}</span>
</header>
<main>
  <div class="kpi-grid">
    <div class="kpi"><h3>Risk Score</h3><p>{report.risk_score}/100</p></div>
    <div class="kpi"><h3>Breaking Findings</h3><p>{report.breaking_count}</p></div>
    <div class="kpi"><h3>Warnings</h3><p>{report.warning_count}</p></div>
    <div class="kpi"><h3>Vulnerabilities</h3><p>{len(report.vulnerabilities)}</p></div>
    <div class="kpi"><h3>Affected Functions</h3><p>{len(report.affected_functions)}</p></div>
  </div>
  <section>
    <h2>Module Risk Heatmap</h2>
    <div class="heatmap">{heatmap_cells}</div>
  </section>
  <section>
    <div style="display:flex;justify-content:space-between;align-items:center;">
      <h2 style="margin:0;">Compatibility Findings &amp; Suggested Fixes</h2>
      <input type="text" id="filterBox" placeholder="Filter by symbol or file..." oninput="filterTable()">
    </div>
    <table id="findingsTable">
      <thead><tr><th>Severity</th><th>Location</th><th>Function</th><th>Symbol</th><th>Suggested Fix</th></tr></thead>
      <tbody>{finding_rows}</tbody>
    </table>
  </section>
  <section>
    <h2>Security Advisories &amp; CVEs</h2>
    <table>
      <thead><tr><th>ID</th><th>Package</th><th>Version</th><th>Severity</th><th>Fixed In</th><th>Summary</th></tr></thead>
      <tbody>{vuln_rows}</tbody>
    </table>
  </section>
  <section>
    <h2>Transitive &amp; Function Call-Chain Graph (Mermaid)</h2>
    <pre><code>{esc(mermaid_src)}</code></pre>
  </section>
</main>
<script>
function filterTable() {{
  const q = document.getElementById('filterBox').value.toLowerCase();
  const rows = document.querySelectorAll('#findingsTable tbody tr');
  rows.forEach(r => {{
    r.style.display = r.innerText.toLowerCase().includes(q) ? '' : 'none';
  }});
}}
</script>
</body>
</html>
"""
