"""End-to-end tests for DependencyImpact analyzer, reporter, watcher, and CLI."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from dependency_impact.analyzer import analyze_project
from dependency_impact.cli import main as cli_main
from dependency_impact.models import ChangeType, DependencyChange, Severity
from dependency_impact.reporter import generate_report
from dependency_impact.watcher import DependencyWatcher


class TestEndToEndImpact(unittest.TestCase):
    def _create_sample_project(self, root: Path) -> tuple[Path, Path, Path]:
        proj = root / "sample_app"
        proj.mkdir()
        (proj / "requirements.txt").write_text("mylib==1.0.0\npydantic==1.10.12\n", encoding="utf-8")
        (proj / "service.py").write_text(
            """
from mylib import Client, old_removed, legacy_func
from pydantic import BaseModel, BaseSettings

class Settings(BaseSettings):
    debug: bool = False

class User(BaseModel):
    name: str

def serialize_user(user: User):
    return user.dict()

def run_query():
    c = Client("https://api.example.com", timeout=5)
    # Safe call (does not pass removed `retries` kwarg):
    c.fetch("/ok")
    # Breaking call (passes removed `retries` kwarg):
    return c.fetch("/fail", retries=2)

def call_deprecated():
    return legacy_func(42)

def entry_point():
    return run_query()
""",
            encoding="utf-8",
        )

        v1 = root / "mylib_v1" / "mylib"
        v2 = root / "mylib_v2" / "mylib"
        v1.mkdir(parents=True)
        v2.mkdir(parents=True)

        (v1 / "__init__.py").write_text(
            """
class Client:
    def __init__(self, url, timeout=10):
        pass
    def fetch(self, path, retries=3):
        return path

def old_removed():
    pass

def legacy_func(x):
    return x
""",
            encoding="utf-8",
        )

        (v2 / "__init__.py").write_text(
            """
import warnings

class Client:
    def __init__(self, url, timeout_seconds=10):
        pass
    def fetch(self, path):
        return path

def legacy_func(x):
    '''
    .. deprecated:: 2.0
       Use new_func instead.
    '''
    warnings.warn("Use new_func instead", DeprecationWarning)
    return x
""",
            encoding="utf-8",
        )
        return proj, v1.parent, v2.parent

    def test_analyze_project_reports_exact_impacts_and_fixes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj, v1_dir, v2_dir = self._create_sample_project(root)

            dep_changes = [
                DependencyChange(
                    package="mylib",
                    old_version="1.0.0",
                    new_version="2.0.0",
                    change_type=ChangeType.MAJOR,
                ),
                DependencyChange(
                    package="pydantic",
                    old_version="1.10.12",
                    new_version="2.9.0",
                    change_type=ChangeType.MAJOR,
                ),
            ]

            report = analyze_project(
                proj,
                dependency_changes=dep_changes,
                source_pairs={"mylib": (v1_dir, v2_dir)},
            )

            self.assertEqual(report.compatibility_status, "breaking")
            self.assertGreater(report.breaking_count, 0)
            self.assertGreater(report.warning_count, 0)

            # Verify safe call `c.fetch("/ok")` at line 16 was NOT flagged,
            # while `c.fetch("/fail", retries=2)` at line 18 WAS flagged.
            fetch_findings = [f for f in report.findings if f.symbol == "mylib.Client.fetch"]
            self.assertEqual(len(fetch_findings), 1)
            self.assertEqual(fetch_findings[0].affected_function, "run_query")
            self.assertIn("entry_point", fetch_findings[0].transitive_callers)

            # Verify param rename suggestion on Client(timeout=5)
            client_init_findings = [
                f for f in report.findings if f.symbol == "mylib.Client.__init__"
            ]
            self.assertEqual(len(client_init_findings), 1)
            self.assertIn("timeout_seconds=", client_init_findings[0].replacement_snippet or "")

            # Verify pydantic v1->v2 built-in rule matched BaseSettings
            pydantic_breaking = [
                f for f in report.findings
                if f.package == "pydantic" and f.severity == Severity.BREAKING
            ]
            self.assertTrue(any("BaseSettings" in f.symbol for f in pydantic_breaking))

            # Verify affected_functions includes direct + transitive functions
            self.assertIn("run_query", report.affected_functions)
            self.assertIn("entry_point", report.affected_functions)
            self.assertIn("call_deprecated", report.affected_functions)

            # Render all report formats
            md = generate_report(report, fmt="markdown")
            self.assertIn("# DependencyImpact Compatibility Report", md)
            self.assertIn("Suggested Fix", md)

            js = json.loads(generate_report(report, fmt="json"))
            self.assertEqual(js["compatibility_status"], "breaking")

            html_out = generate_report(report, fmt="html")
            self.assertIn("<!DOCTYPE html>", html_out)

    def test_watcher_auto_scans_on_manifest_update(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj, _, _ = self._create_sample_project(root)

            triggered = []
            report_out = proj / ".dependency_impact" / "report.md"
            watcher = DependencyWatcher(
                proj,
                report_path=report_out,
                on_report=triggered.append,
            )
            watcher.initialize()

            # No change yet -> None
            self.assertIsNone(watcher.check_once())

            # Update pydantic in requirements.txt
            (proj / "requirements.txt").write_text(
                "mylib==1.0.0\npydantic==2.8.0\n",
                encoding="utf-8",
            )
            report = watcher.check_once()
            self.assertIsNotNone(report)
            self.assertEqual(len(triggered), 1)
            self.assertTrue(report_out.is_file())
            self.assertIn("BaseSettings", report_out.read_text(encoding="utf-8"))

    def test_cli_scan_and_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj, v1_dir, v2_dir = self._create_sample_project(root)
            out_md = root / "out.md"

            exit_code = cli_main(
                [
                    "scan",
                    str(proj),
                    "--package",
                    "mylib",
                    "--old-version",
                    "1.0.0",
                    "--new-version",
                    "2.0.0",
                    "--old-source",
                    str(v1_dir),
                    "--new-source",
                    str(v2_dir),
                    "--output",
                    str(out_md),
                    "--fail-on-breaking",
                ]
            )
            self.assertEqual(exit_code, 1)
            self.assertTrue(out_md.is_file())

            diff_code = cli_main(
                ["diff", str(v1_dir), str(v2_dir), "--package", "mylib"]
            )
            self.assertEqual(diff_code, 0)


if __name__ == "__main__":
    unittest.main()
