"""Compatibility report generation in Markdown, JSON, HTML, SARIF, JUnit, and terminal text."""

from __future__ import annotations

import json
from pathlib import Path

from .exporters import (
    export_interactive_dashboard_html,
    export_junit_xml,
    export_sarif,
)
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
        f"- **Security Advisories:** {len(report.vulnerabilities)} | **License Issues:** {sum(1 for l in report.license_findings if l.status == 'incompatible')}",
        "",
    ]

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

    lines.append("## 2. Affected Functions")
    lines.append("")
    if report.affected_functions:
        for fn in report.affected_functions:
            lines.append(f"- `{fn}`")
    else:
        lines.append("_No project functions are affected._")
    lines.append("")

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
            if finding.owner:
                lines.append(f"- **Owner:** `{finding.owner}`")
            if finding.transitive_callers:
                callers_str = ", ".join(f"`{c}`" for c in finding.transitive_callers)
                lines.append(f"- **Transitive Callers:** {callers_str}")
            lines.append(f"- **Confidence:** {finding.confidence}")
            lines.append(f"- **Issue:** {finding.description}")
            lines.append(f"- **Suggested Fix:** {finding.suggested_fix}")
            if finding.doc_url:
                lines.append(f"- **Documentation:** {finding.doc_url}")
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

    if report.vulnerabilities:
        lines.append("## 4. Security Vulnerabilities & Advisories")
        lines.append("")
        lines.append("| Advisory | Package | Version | Severity | Fixed In | Summary |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for v in report.vulnerabilities:
            summary_clean = v.summary.replace("|", "\\|")
            fixed_str = ", ".join(v.fixed_versions) or "-"
            lines.append(
                f"| `{v.advisory_id}` | `{v.package}` | {v.installed_version or '-'} | **{v.severity}** | {fixed_str} | {summary_clean} |"
            )
        lines.append("")

    if report.recommendations:
        lines.append("## 5. Safe Upgrade Recommendations")
        lines.append("")
        for rec in report.recommendations:
            lines.append(
                f"- **`{rec.package}`** `{rec.current_version}` -> `{rec.recommended_version}` (safety: {rec.safety_score}/100): {rec.reason}"
            )
        lines.append("")

    return "\n".join(lines)


def render_json(report: CompatibilityReport, indent: int = 2) -> str:
    return json.dumps(report.to_dict(), indent=indent)


def render_html(report: CompatibilityReport) -> str:
    return export_interactive_dashboard_html(report)


def render_terminal(report: CompatibilityReport) -> str:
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
            tag = f.severity.value.upper()
            lines.append(
                f"  [{tag}] {f.file_path}:{f.line} in {f.affected_function} -> {f.symbol}"
            )
            lines.append(f"      Issue: {f.description}")
            lines.append(f"      Fix:   {f.suggested_fix}")
            if f.replacement_snippet:
                lines.append(f"      Try:   {f.replacement_snippet}")
    else:
        lines.append("No compatibility issues detected.")

    if report.vulnerabilities:
        lines.append("")
        lines.append(f"Security Advisories ({len(report.vulnerabilities)}):")
        for v in report.vulnerabilities:
            lines.append(
                f"  [{v.severity}] {v.advisory_id} in {v.package}=={v.installed_version}: {v.summary}"
            )

    return "\n".join(lines)


def generate_report(
    report: CompatibilityReport,
    fmt: str = "markdown",
    output_path: str | Path | None = None,
) -> str:
    """Render a CompatibilityReport in markdown, json, html, sarif, junit, or text."""
    norm_fmt = fmt.lower()
    if norm_fmt in ("md", "markdown"):
        content = render_markdown(report)
    elif norm_fmt == "json":
        content = render_json(report)
    elif norm_fmt == "html":
        content = render_html(report)
    elif norm_fmt == "sarif":
        content = export_sarif(report)
    elif norm_fmt in ("junit", "junit-xml", "xml"):
        content = export_junit_xml(report)
    elif norm_fmt in ("text", "terminal", "console"):
        content = render_terminal(report)
    else:
        raise ValueError(f"Unsupported report format: {fmt}")

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(content, encoding="utf-8")

    return content
