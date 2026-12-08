# DependencyImpact – Automated Dependency Change Analyzer

**DependencyImpact** automatically scans a Python project whenever a dependency is updated, identifies breaking API changes, traces affected functions (including transitive callers), detects deprecated APIs, and generates compatibility reports with concrete suggested fixes.

## Features

- **Automatic Dependency Change Detection**: Parses `pyproject.toml`, `requirements*.txt`, `poetry.lock`, `uv.lock`, and `Pipfile.lock`; compares against a saved baseline (`.dependency_impact/state.json`), git history (`HEAD~1`), or manifest pairs; and includes a continuous `DependencyWatcher` + Git/CI hook generators.
- **AST-Based Project Scanner & Call Graph**: Scans your Python codebase with `ast` (resolving import aliases, `from ... import ...`, class inheritance, instance types, and call-site positional/keyword arguments) and builds an internal reverse call graph to identify both directly and transitively affected functions.
- **API Signature & Deprecation Diff Engine**: Extracts public API signatures and deprecation markers (`@deprecated`, `warnings.warn(..., DeprecationWarning)`, docstring `.. deprecated::`) from package source trees, saved snapshots, or installed packages, detecting removed/renamed symbols, removed parameters, added required parameters, positional/keyword shifts, and reordered parameters.
- **Built-in & Custom Migration Rules**: Ships with curated rules for major ecosystem upgrades (e.g., Pydantic v1→v2, SQLAlchemy 1.4→2.0, Pandas 1→2, NumPy 1→2, urllib3 1→2, Flask 2→3) and supports project-specific `.dependency_impact/rules.json`.
- **Multi-Format Compatibility Reports**: Generates Markdown, JSON, HTML, and terminal reports with risk scores, affected functions, code snippets, and suggested replacements.

## Installation

```bash
pip install -e .
```

## Quick Start (CLI)

1. **Capture a baseline snapshot before updating dependencies:**
   ```bash
   dependency-impact snapshot .
   ```
2. **After updating a dependency, scan your project:**
   ```bash
   dependency-impact scan . --format markdown --output compatibility-report.md
   ```
3. **Compare two dependency manifests or git commits:**
   ```bash
   dependency-impact scan . --old-manifest requirements.old.txt --new-manifest requirements.txt
   dependency-impact scan . --git-base HEAD~1 --fail-on-breaking
   ```
4. **Watch manifests automatically during development:**
   ```bash
   dependency-impact watch . --output .dependency_impact/latest_report.md
   ```
5. **Install automated Git hook or GitHub Actions workflow:**
   ```bash
   dependency-impact init-hook . --type git
   dependency-impact init-hook . --type github-action
   ```

## Python API

```python
from dependency_impact import analyze_project, generate_report

report = analyze_project(
    "/path/to/project",
    source_pairs={"mylib": ("/path/to/mylib_v1", "/path/to/mylib_v2")},
)
print(generate_report(report, fmt="markdown"))
```
