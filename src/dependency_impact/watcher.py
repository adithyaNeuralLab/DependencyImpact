"""Automated dependency watcher and CI/Git hook generators."""

from __future__ import annotations

import hashlib
import time
from pathlib import Path
from typing import Callable

from .analyzer import analyze_project
from .manifest import (
    diff_dependencies,
    discover_manifests,
    load_saved_state,
    parse_project_manifests,
    save_state,
)
from .models import CompatibilityReport, DependencySpec
from .reporter import generate_report


def _hash_manifests(paths: list[Path]) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for p in paths:
        try:
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            hashes[str(p)] = digest
        except OSError:
            continue
    return hashes


class DependencyWatcher:
    """Monitors dependency manifests and automatically scans on dependency updates."""

    def __init__(
        self,
        project_root: str | Path,
        report_path: str | Path | None = None,
        report_format: str = "markdown",
        poll_interval: float = 2.0,
        on_report: Callable[[CompatibilityReport], None] | None = None,
    ) -> None:
        self.project_root = Path(project_root).resolve()
        self.report_path = (
            Path(report_path)
            if report_path is not None
            else self.project_root / ".dependency_impact" / "latest_report.md"
        )
        self.report_format = report_format
        self.poll_interval = poll_interval
        self.on_report = on_report

        self._last_hashes: dict[str, str] = {}
        self._last_deps: dict[str, DependencySpec] = {}
        self._initialized = False

    def initialize(self) -> dict[str, DependencySpec]:
        """Capture initial manifest hashes and baseline dependency state."""
        manifests = discover_manifests(self.project_root)
        self._last_hashes = _hash_manifests(manifests)
        saved = load_saved_state(self.project_root)
        current = parse_project_manifests(self.project_root, manifests)
        if not saved and current:
            save_state(self.project_root, current)
            self._last_deps = current
        else:
            self._last_deps = saved or current
        self._initialized = True
        return self._last_deps

    def check_once(self) -> CompatibilityReport | None:
        """Check manifests once; if any dependency changed, run analysis and emit report."""
        if not self._initialized:
            self.initialize()

        manifests = discover_manifests(self.project_root)
        current_hashes = _hash_manifests(manifests)
        if current_hashes == self._last_hashes:
            return None

        self._last_hashes = current_hashes
        new_deps = parse_project_manifests(self.project_root, manifests)
        changes = diff_dependencies(self._last_deps, new_deps)
        if not changes:
            return None

        report = analyze_project(self.project_root, dependency_changes=changes)
        generate_report(report, fmt=self.report_format, output_path=self.report_path)
        save_state(self.project_root, new_deps)
        self._last_deps = new_deps

        if self.on_report is not None:
            self.on_report(report)
        return report

    def watch(self, max_cycles: int | None = None) -> list[CompatibilityReport]:
        """Poll manifests continuously (or for `max_cycles` iterations) and scan on updates."""
        if not self._initialized:
            self.initialize()

        reports: list[CompatibilityReport] = []
        cycles = 0
        try:
            while max_cycles is None or cycles < max_cycles:
                report = self.check_once()
                if report is not None:
                    reports.append(report)
                cycles += 1
                if max_cycles is not None and cycles >= max_cycles:
                    break
                time.sleep(self.poll_interval)
        except KeyboardInterrupt:
            pass
        return reports


def install_git_hook(project_root: str | Path, hook_name: str = "post-merge") -> Path:
    """Install a git hook that automatically runs dependency-impact when manifests change."""
    root = Path(project_root).resolve()
    hooks_dir = root / ".git" / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / hook_name

    script = """#!/usr/bin/env sh
# Installed by DependencyImpact - Automated Dependency Change Analyzer
changed_files=$(git diff-tree -r --name-only --no-commit-id ORIG_HEAD HEAD 2>/dev/null || git diff --name-only HEAD~1 HEAD 2>/dev/null)
if echo "$changed_files" | grep -qE '(pyproject\\.toml|requirements.*\\.txt|poetry\\.lock|uv\\.lock|Pipfile\\.lock)'; then
  echo "[DependencyImpact] Dependency manifest change detected. Scanning project..."
  dependency-impact scan --git-base HEAD~1 --output .dependency_impact/latest_report.md
fi
"""
    hook_path.write_text(script, encoding="utf-8")
    try:
        hook_path.chmod(0o755)
    except OSError:
        pass
    return hook_path


def generate_github_action(project_root: str | Path) -> Path:
    """Create a GitHub Actions workflow to run DependencyImpact on dependency PRs."""
    root = Path(project_root).resolve()
    wf_dir = root / ".github" / "workflows"
    wf_dir.mkdir(parents=True, exist_ok=True)
    wf_path = wf_dir / "dependency-impact.yml"

    workflow = """name: DependencyImpact Compatibility Check

on:
  pull_request:
    paths:
      - 'pyproject.toml'
      - 'requirements*.txt'
      - 'poetry.lock'
      - 'uv.lock'
      - 'Pipfile.lock'

jobs:
  analyze:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 2
      - uses: actions/setup-python@v5
        with:
          python-version: '3.11'
      - name: Install DependencyImpact
        run: pip install DependencyImpact
      - name: Run Dependency Impact Scan
        run: |
          dependency-impact scan --git-base HEAD~1 --format markdown --output compatibility-report.md --fail-on-breaking
      - name: Upload Compatibility Report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: compatibility-report
          path: compatibility-report.md
"""
    wf_path.write_text(workflow, encoding="utf-8")
    return wf_path
