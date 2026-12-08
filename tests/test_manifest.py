"""Tests for manifest parsing and dependency change detection."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from dependency_impact.manifest import (
    classify_version_change,
    diff_dependencies,
    load_saved_state,
    parse_poetry_lock_text,
    parse_project_manifests,
    parse_pyproject_text,
    parse_requirements_text,
    save_state,
)
from dependency_impact.models import ChangeType


class TestManifestParsing(unittest.TestCase):
    def test_parse_requirements(self) -> None:
        text = """
        # comment
        requests==2.28.1
        pydantic>=1.10.0,<2.0
        PyYAML~=6.0.1 ; python_version >= "3.10"
        -r extra.txt
        """
        deps = parse_requirements_text(text)
        self.assertIn("requests", deps)
        self.assertEqual(deps["requests"].pinned_version, "2.28.1")
        self.assertEqual(deps["pydantic"].pinned_version, "1.10.0")
        self.assertEqual(deps["pyyaml"].pinned_version, "6.0.1")

    def test_parse_pyproject_pep621_and_poetry(self) -> None:
        toml_text = """
        [project]
        name = "demo"
        dependencies = [
            "httpx==0.25.0",
            "pandas>=1.5.0",
        ]

        [tool.poetry.dependencies]
        python = "^3.11"
        sqlalchemy = "^1.4.46"
        """
        deps = parse_pyproject_text(toml_text)
        self.assertEqual(deps["httpx"].pinned_version, "0.25.0")
        self.assertEqual(deps["pandas"].pinned_version, "1.5.0")
        self.assertEqual(deps["sqlalchemy"].pinned_version, "1.4.46")
        self.assertNotIn("python", deps)

    def test_parse_poetry_lock(self) -> None:
        lock = """
        [[package]]
        name = "urllib3"
        version = "2.2.1"
        """
        deps = parse_poetry_lock_text(lock)
        self.assertEqual(deps["urllib3"].pinned_version, "2.2.1")

    def test_classify_version_change(self) -> None:
        self.assertEqual(classify_version_change("1.2.3", "2.0.0"), ChangeType.MAJOR)
        self.assertEqual(classify_version_change("1.2.3", "1.3.0"), ChangeType.MINOR)
        self.assertEqual(classify_version_change("1.2.3", "1.2.4"), ChangeType.PATCH)
        self.assertEqual(classify_version_change("0.1.0", "0.2.0"), ChangeType.MAJOR)
        self.assertEqual(classify_version_change(None, "1.0.0"), ChangeType.ADDED)
        self.assertEqual(classify_version_change("1.0.0", None), ChangeType.REMOVED)

    def test_diff_and_state_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            req = root / "requirements.txt"
            req.write_text("requests==2.28.0\npydantic==1.10.12\n", encoding="utf-8")
            old_deps = parse_project_manifests(root)
            save_state(root, old_deps)

            req.write_text("requests==2.32.3\npydantic==2.9.0\nrich==13.0.0\n", encoding="utf-8")
            loaded_old = load_saved_state(root)
            new_deps = parse_project_manifests(root)
            changes = {c.package.lower(): c for c in diff_dependencies(loaded_old, new_deps)}

            self.assertEqual(changes["requests"].change_type, ChangeType.MINOR)
            self.assertEqual(changes["pydantic"].change_type, ChangeType.MAJOR)
            self.assertEqual(changes["rich"].change_type, ChangeType.ADDED)


if __name__ == "__main__":
    unittest.main()
