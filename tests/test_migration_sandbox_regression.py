"""Tests for migration generator, AI assistant, sandbox, regression, simulator, and usage intel."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from dependency_impact.ai_assistant import generate_ai_migration_assistance
from dependency_impact.analyzer import analyze_project
from dependency_impact.changelog_intel import parse_release_notes_text
from dependency_impact.history_and_sim import (
    backup_manifests,
    rollback_manifests,
    simulate_upgrade,
)
from dependency_impact.lifecycle import analyze_deprecation_lifecycle
from dependency_impact.migrator import apply_migration_plan, generate_migration_plan
from dependency_impact.models import (
    ApiSnapshot,
    ChangeType,
    DependencyChange,
    DeprecationInfo,
    SymbolSpec,
)
from dependency_impact.regression import detect_function_regression, detect_object_behavior_changes
from dependency_impact.sandbox_runner import compare_sandboxed_runs
from dependency_impact.usage_intel import analyze_usage_intelligence


class TestMigrationSandboxRegression(unittest.TestCase):
    def test_migrator_approval_and_ai_assistance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requirements.txt").write_text("pydantic==2.9.0\n", encoding="utf-8")
            (root / "models.py").write_text(
                "from pydantic import BaseModel, BaseSettings\n\nclass User(BaseModel):\n    name: str\n\ndef dump(u: User):\n    return u.dict()\n",
                encoding="utf-8",
            )
            dc = [
                DependencyChange(
                    package="pydantic",
                    old_version="1.10.12",
                    new_version="2.9.0",
                    change_type=ChangeType.MAJOR,
                )
            ]
            report = analyze_project(root, dependency_changes=dc, offline=True)
            plan = generate_migration_plan(report, project_root=root)
            self.assertIn("from pydantic_settings import BaseSettings", plan.combined_diff)

            with self.assertRaises(PermissionError):
                apply_migration_plan(plan, approved=False)

            updated = apply_migration_plan(plan, approved=True)
            self.assertIn("models.py", updated)
            self.assertIn("pydantic_settings", (root / "models.py").read_text(encoding="utf-8"))

            guidance = generate_ai_migration_assistance(report.findings[0], root, offline=True)
            self.assertGreater(guidance.confidence_score, 0.5)

    def test_sandbox_and_behavioral_regression(self) -> None:
        def fn_v1(x: float, scale: int = 1) -> float:
            return x * scale

        def fn_v2(x: float, scale: int = 2) -> str:
            return str(x * scale)

        diffs = detect_function_regression(fn_v1, fn_v2, [((2.0,), {})])
        cats = {d.category for d in diffs}
        self.assertIn("default_value", cats)
        self.assertIn("return_type", cats)
        self.assertIn("output_value", cats)

        class ObjV1:
            a = 1
            b = 2

        class ObjV2:
            a = 1

        obj_diffs = detect_object_behavior_changes(ObjV1(), ObjV2())
        self.assertTrue(any(d.category == "attributes" for d in obj_diffs))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tests_dir = root / "tests"
            tests_dir.mkdir()
            (root / "v1_pkg.py").write_text("VALUE = 1\n", encoding="utf-8")
            (tests_dir / "test_demo.py").write_text(
                "import os, unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(os.environ.get('MODE', 'old'), 'old')\n",
                encoding="utf-8",
            )
            # Test sandbox comparison using two isolated runs
            sbx = compare_sandboxed_runs(
                root,
                create_venv=False,
                test_command=["-m", "unittest", "discover", "-s", "tests"],
            )
            self.assertTrue(sbx.old_outcome.passed)
            self.assertFalse(sbx.regression_detected)

    def test_simulator_rollback_usage_intel_lifecycle_changelog(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requirements.txt").write_text(
                "requests>=2.28,<2.32\nhttpx==0.27.0\nunused-lib==1.0.0\n",
                encoding="utf-8",
            )
            (root / "app.py").write_text(
                "import requests\nimport json\nimport mysterious_undeclared_pkg\nprint(requests.__name__)\n",
                encoding="utf-8",
            )

            # Usage intel
            ui = analyze_usage_intelligence(root)
            self.assertIn("unused-lib", ui.unused_packages)
            self.assertTrue(any(u.imported_name == "json" for u in ui.unused_imports))
            self.assertTrue(any(r["category"] == "HTTP Clients" for r in ui.redundant_dependencies))
            self.assertTrue(any(m["import_name"] == "mysterious_undeclared_pkg" for m in ui.missing_from_manifest))

            # Upgrade simulation catches <2.32 conflict
            sim = simulate_upgrade(root, {"requests": "2.32.3"})
            self.assertFalse(sim["safe_to_proceed"])
            self.assertGreater(len(sim["constraint_conflicts"]), 0)

            # Backup & rollback
            bdir = backup_manifests(root, label="pre-upgrade")
            (root / "requirements.txt").write_text("requests==2.32.3\n", encoding="utf-8")
            rb = rollback_manifests(root, backup_dir=bdir)
            self.assertIn("requirements.txt", rb["restored"])
            self.assertIn("<2.32", (root / "requirements.txt").read_text(encoding="utf-8"))

        # Lifecycle tracker
        snap = ApiSnapshot(
            package="demo",
            version="2.0.0",
            symbols={
                "demo.old_fn": SymbolSpec(
                    qualname="demo.old_fn",
                    kind="function",
                    deprecated=DeprecationInfo(
                        message="Will be removed in 2.0",
                        since="1.0.0",
                        remove_in="2.0.0",
                        replacement="demo.new_fn",
                    ),
                )
            },
        )
        entries = analyze_deprecation_lifecycle(snap)
        self.assertEqual(entries[0].removal_risk, "IMMINENT")

        # Release notes parser
        notes = parse_release_notes_text(
            "demo",
            "- BREAKING: Removed `old_fn`.\n- Deprecated `legacy_call`; migrate to `new_call` instead.",
            version="2.0.0",
        )
        self.assertEqual(len(notes.breaking_notes), 1)
        self.assertEqual(len(notes.deprecation_notes), 1)


if __name__ == "__main__":
    unittest.main()
