"""Tests for exporters, CI integrations, visualizer, notifications, dashboard, config & plugins."""

from __future__ import annotations

import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from dependency_impact.analyzer import analyze_project
from dependency_impact.ci_integrations import evaluate_policy, generate_ci_config
from dependency_impact.config import discover_monorepo_workspaces, load_config
from dependency_impact.dashboard import collect_repositories_status, render_central_dashboard_html
from dependency_impact.exporters import export_junit_xml, export_sarif
from dependency_impact.models import ChangeType, DependencyChange, Severity, VulnerabilityFinding
from dependency_impact.notifications import build_notification_payload
from dependency_impact.plugins import PluginRegistry
from dependency_impact.visualizer import render_dot_graph, render_mermaid_impact_graph


class TestExportersCiDashboardPlugins(unittest.TestCase):
    def test_exporters_visualizer_notifications_and_ci(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".dependency_impact.toml").write_text(
                'ignore_packages = ["ignored-pkg"]\n[ownership]\n"*.py" = "@platform-team"\n',
                encoding="utf-8",
            )
            (root / "requirements.txt").write_text("pydantic==2.9.0\n", encoding="utf-8")
            (root / "app.py").write_text(
                "from pydantic import BaseSettings\nclass S(BaseSettings): pass\n",
                encoding="utf-8",
            )

            cfg = load_config(root)
            self.assertEqual(cfg.get_owner("app.py"), "@platform-team")

            report = analyze_project(
                root,
                dependency_changes=[
                    DependencyChange(
                        package="pydantic",
                        old_version="1.10.12",
                        new_version="2.9.0",
                        change_type=ChangeType.MAJOR,
                    )
                ],
                record_history=True,
                offline=True,
                config=cfg,
            )
            self.assertEqual(report.findings[0].owner, "@platform-team")
            self.assertIn("history", report.metadata)

            # SARIF
            sarif = json.loads(export_sarif(report))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertGreater(len(sarif["runs"][0]["results"]), 0)

            # JUnit XML
            junit_xml = export_junit_xml(report)
            suite = ET.fromstring(junit_xml)
            self.assertGreater(int(suite.attrib["failures"]), 0)

            # Graphs
            mermaid = render_mermaid_impact_graph(report)
            self.assertIn("flowchart LR", mermaid)
            dot = render_dot_graph(report)
            self.assertIn("digraph DependencyImpact", dot)

            # Notifications
            slack_payload = build_notification_payload(report, channel="slack")
            self.assertIn("blocks", slack_payload)
            teams_payload = build_notification_payload(report, channel="teams")
            self.assertEqual(teams_payload["@type"], "MessageCard")

            # Policy evaluation
            passed, violations = evaluate_policy(report)
            self.assertFalse(passed)
            self.assertGreater(len(violations), 0)

            # CI generators
            for prov in ("github-actions", "gitlab", "jenkins", "azure-devops", "pre-commit"):
                out = generate_ci_config(root, prov)
                self.assertTrue(out.is_file())

    def test_monorepo_dashboard_and_plugins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg_a = root / "packages" / "service_a"
            pkg_a.mkdir(parents=True)
            (pkg_a / "pyproject.toml").write_text('[project]\nname="service-a"\n', encoding="utf-8")
            (pkg_a / "main.py").write_text("print('ok')\n", encoding="utf-8")

            workspaces = discover_monorepo_workspaces(root)
            self.assertEqual(len(workspaces), 1)

            summaries = collect_repositories_status([pkg_a])
            self.assertEqual(len(summaries), 1)
            html_dash = render_central_dashboard_html(summaries)
            self.assertIn("service_a", html_dash)

            reg = PluginRegistry()
            reg.register_vulnerability_db("custom-db", object())
            self.assertEqual(reg.summary()["vulnerability_dbs"], 1)


if __name__ == "__main__":
    unittest.main()
