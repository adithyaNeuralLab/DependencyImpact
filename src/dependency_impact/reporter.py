"""Compatibility report generation in Markdown, JSON, HTML, and terminal text."""

from __future__ import annotations

import html
import json
from pathlib import Path

from .models import CompatibilityReport, Severity


def render_markdown(report: CompatibilityReport) -> str:
    """Render a CompatibilityReport as a structured Markdown document."""
    status_badge = {
        "breaking": "BREAKING CHANGES DETECTED",
        "warnings": "DEPRECATIONS / WARNINGS DETECTED",
        "compatible": "COMPATIBLE",
    }.get(report.compatibility_status, report.compatibility_status.upper())

    lines: list[str] = [
        "# DependencyImpact Compatibility Report",
        "",
        f"- **Project:** `{report.project_root}`",
        f"- **Generated:** {report.generated_at}",
        f"- **Status:** **{status_badge}** (Risk Score: {report.risk_score}/100)",
        f"- **Files Scanned:** {report.files_scanned} | **Dependency Usages Found:** {report.usages_found}",
        f"- **Findings:** {report.breaking_count} breaking, {report.warning_count} warnings, {report.info_count} info",
        "",
    ]

    # 1. Dependency Changes
    lines.append("## 1. Updated Dependencies")
    lines.append("")
    if report.dependency_changes:
        lines.append("| Package | Old Version | New Version | Change Type | Source |")
        lines.append("| --- | --- | --- | --- | --- |")
        for dc in report.dependency_changes:
            lines.append(
                f"| `{dc.package}` | {dc.old_version or '-'} | {dc.new_version or '-'} | `{dc.change_type.value}` | `{dc.source_file or '-'}` |"
            )
    else:
        lines.append("_No dependency changes detected._")
    lines.append("")

    # 2. Affected Functions
    lines.append("## 2. Affected Functions")
    lines.append("")
    if report.affected_functions:
        for fn in report.affected_functions:
            lines.append(f"- `{fn}`")
    else:
        lines.append("_No project functions are affected._")
    lines.append("")

    # 3. Findings & Suggested Fixes
    lines.append("## 3. Compatibility Findings & Suggested Fixes")
    lines.append("")
    if not report.findings:
        lines.append("All scanned usages appear compatible with the updated dependencies.")
        lines.append("")
    else:
        for idx, finding in enumerate(report.findings, start=1):
            sev_label = finding.severity.value.upper()
            lines.append(
                f"### {idx}. [{sev_label}] `{finding.symbol}` ({finding.change_kind.value})"
            )
            lines.append("")
            lines.append(f"- **Location:** `{finding.file_path}:{finding.line}`")
            lines.append(f"- **Affected Function:** `{finding.affected_function}`")
            if finding.transitive_callers:
                callers_str = ", ".join(f"`{c}`" for c in finding.transitive_callers)
                lines.append(f"- **Transitive Callers:** {callers_str}")
            lines.append(f"- **Confidence:** {finding.confidence}")
            lines.append(f"- **Issue:** {finding.description}")
            lines.append(f"- **Suggested Fix:** {finding.suggested_fix}")
            if finding.code_snippet:
                lines.append("")
                lines.append("```python")
                lines.append(f"# Current ({finding.file_path}:{finding.line}):")
                lines.append(finding.code_snippet)
                if finding.replacement_snippet:
                    lines.append("# Suggested replacement:")
                    lines.append(finding.replacement_snippet)
                lines.append("```")
            lines.append("")

    # 4. All Detected API Changes (including unused ones)
    if report.api_changes:
        lines.append("## 4. Detected Upstream API Changes")
        lines.append("")
        lines.append("| Package | Symbol | Kind | Severity | Details |")
        lines.append("| --- | --- | --- | --- | --- |")
        for ac in report.api_changes:
            desc = ac.description.replace("|", "\\|")
            lines.append(
                f"| `{ac.package}` | `{ac.symbol}` | `{ac.change_kind.value}` | `{ac.severity.value}` | {desc} |"
            )
        lines.append("")

    return "\n".join(lines)


def render_json(report: CompatibilityReport, indent: int = 2) -> str:
    """Render a CompatibilityReport as JSON."""
    return json.dumps(report.to_dict(), indent=indent)


def render_html(report: CompatibilityReport) -> str:
    """Render a self-contained HTML compatibility report."""
    esc = html.escape
    dep_rows = "".join(
        f"<tr><td><code>{esc(d.package)}</code></td>"
        f"<td>{esc(d.old_version or '-')}</td>"
        f"<td>{esc(d.new_version or '-')}</td>"
        f"<td><span class='badge badge-{esc(d.change_type.value)}'>{esc(d.change_type.value)}</span></td></tr>"
        for d in report.dependency_changes
    ) or "<tr><td colspan='4'>No dependency changes detected.</td></tr>"

    finding_cards = []
    for f in report.findings:
        callers = (
            f"<div><strong>Transitive Callers:</strong> {', '.join(f'<code>{esc(c)}</code>' for c in f.transitive_callers)}</div>"
            if f.transitive_callers
            else ""
        )
        snippet_block = ""
        if f.code_snippet:
            rep = (
                f"\n# Suggested:\n{f.replacement_snippet}"
                if f.replacement_snippet
                else ""
            )
            snippet_block = f"<pre><code>{esc(f.code_snippet)}{esc(rep)}</code></pre>"
        finding_cards.append(
            f"<div class='card card-{esc(f.severity.value)}'>"
            f"<div class='card-title'><span class='badge badge-{esc(f.severity.value)}'>{esc(f.severity.value.upper())}</span> "
            f"<code>{esc(f.symbol)}</code> <small>({esc(f.change_kind.value)})</small></div>"
            f"<div><strong>Location:</strong> <code>{esc(f.file_path)}:{f.line}</code> | "
            f"<strong>Function:</strong> <code>{esc(f.affected_function)}</code></div>"
            f"{callers}"
            f"<p>{esc(f.description)}</p>"
            f"<p><strong>Suggested Fix:</strong> {esc(f.suggested_fix)}</p>"
            f"{snippet_block}</div>"
        )

    findings_html = "".join(finding_cards) if finding_cards else "<p>No compatibility issues found.</p>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>DependencyImpact Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 2rem auto; max-width: 960px; color: #1f2937; line-height: 1.5; padding: 0 1rem; }}
  h1, h2 {{ color: #111827; }}
  table {{ width: 100%; border-collapse: collapse; margin: 1rem 0; }}
  th, td {{ border: 1px solid #e5e7eb; padding: 0.5rem 0.75rem; text-align: left; }}
  th {{ background: #f9fafb; }}
  code {{ background: #f3f4f6; padding: 0.1rem 0.3rem; border-radius: 4px; font-size: 0.9em; }}
  pre {{ background: #111827; color: #f9fafb; padding: 0.75rem; border-radius: 6px; overflow-x: auto; }}
  pre code {{ background: transparent; color: inherit; padding: 0; }}
  .badge {{ display: inline-block; padding: 0.15rem 0.5rem; border-radius: 999px; font-size: 0.75rem; font-weight: 600; text-transform: uppercase; }}
  .badge-breaking, .badge-major {{ background: #fee2e2; color: #991b1b; }}
  .badge-warning, .badge-minor {{ background: #fef3c7; color: #92400e; }}
  .badge-info, .badge-patch, .badge-compatible {{ background: #dcfce7; color: #166534; }}
  .card {{ border: 1px solid #e5e7eb; border-left: 4px solid #6b7280; border-radius: 6px; padding: 1rem; margin: 0.75rem 0; }}
  .card-breaking {{ border-left-color: #dc2626; }}
  .card-warning {{ border-left-color: #d97706; }}
  .card-title {{ font-size: 1.05rem; margin-bottom: 0.4rem; }}
</style>
</head>
<body>
  <h1>DependencyImpact Compatibility Report</h1>
  <p><strong>Project:</strong> <code>{esc(report.project_root)}</code><br>
     <strong>Status:</strong> <span class="badge badge-{esc(report.compatibility_status)}">{esc(report.compatibility_status)}</span>
     &nbsp;|&nbsp; <strong>Risk Score:</strong> {report.risk_score}/100
     &nbsp;|&nbsp; <strong>Files Scanned:</strong> {report.files_scanned}</p>
  <h2>Updated Dependencies</h2>
  <table><thead><tr><th>Package</th><th>Old</th><th>New</th><th>Type</th></tr></thead><tbody>{dep_rows}</tbody></table>
  <h2>Findings &amp; Suggested Fixes</h2>
  {findings_html}
</body>
</html>
"""


def render_terminal(report: CompatibilityReport) -> str:
    """Render a concise, readable summary for terminal stdout."""
    lines: list[str] = [
        f"DependencyImpact Report ({report.compatibility_status.upper()}, risk={report.risk_score}/100)",
        f"Project: {report.project_root}",
        f"Scanned {report.files_scanned} files, {report.usages_found} dependency usages.",
        "",
    ]
    if report.dependency_changes:
        lines.append("Updated Dependencies:")
        for dc in report.dependency_changes:
            lines.append(
                f"  - {dc.package}: {dc.old_version or '?'} -> {dc.new_version or '?'} [{dc.change_type.value}]"
            )
        lines.append("")

    if report.findings:
        lines.append(
            f"Findings ({report.breaking_count} breaking, {report.warning_count} warnings):"
        )
        for f in report.findings:
            tag = "BREAKING" if f.severity == Severity.BREAKING else f.severity.value.upper()
            lines.append(
                f"  [{tag}] {f.file_path}:{f.line} in {f.affected_function} -> {f.symbol}"
            )
            lines.append(f"      Issue: {f.description}")
            lines.append(f"      Fix:   {f.suggested_fix}")
            if f.replacement_snippet:
                lines.append(f"      Try:   {f.replacement_snippet}")
    else:
        lines.append("No compatibility issues detected.")

    return "\n".join(lines)


def generate_report(
    report: CompatibilityReport,
    fmt: str = "markdown",
    output_path: str | Path | None = None,
) -> str:
    """Render a CompatibilityReport in the requested format and optionally write it to disk."""
    norm_fmt = fmt.lower()
    if norm_fmt in ("md", "markdown"):
        content = render_markdown(report)
    elif norm_fmt == "json":
        content = render_json(report)
    elif norm_fmt == "html":
        content = render_html(report)
    elif norm_fmt in ("text", "terminal", "console"):
        content = render_terminal(report)
    else:
        raise ValueError(f"Unsupported report format: {fmt}")

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(content, encoding="utf-8")

    return content
