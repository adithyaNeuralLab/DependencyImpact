# DependencyImpact – Automated Dependency Change, Security & Migration Analyzer

**DependencyImpact** automatically scans projects whenever dependencies are updated, identifies breaking API changes and behavioral regressions, traces affected functions (including transitive callers), detects deprecated APIs and CVEs, recommends safe upgrades, generates automated migration patches, and outputs actionable compatibility reports across multiple ecosystems.

## Key Capabilities

- **Breaking API & Signature Diff Engine**: Extracts public APIs and deprecations (`@deprecated`, `warnings.warn(..., DeprecationWarning)`, docstring `.. deprecated::`) from source trees, saved snapshots, or installed packages; detects removed/renamed symbols, removed/renamed/reordered/new required parameters, and positional/keyword shifts.
- **AST + Semantic Code Analysis**: Scans Python codebases with `ast` (resolving aliases, inheritance, local instance types, and internal call graphs for transitive caller impact) plus semantic patterns (dynamic imports `importlib.import_module`, reflection `getattr`/`setattr`, monkey patching, decorators, `INSTALLED_APPS` / `entry_points`, and optional LSP diagnostics).
- **Vulnerability & Supply-Chain Security**: Queries **OSV.dev**, **GitHub Advisory Database**, and **PyPI** security metadata (with offline advisory cache fallback) across direct and transitive dependencies; detects typosquatting, dependency confusion, yanked releases, and generates **CycloneDX 1.5** & **SPDX 2.3** SBOMs.
- **Automated Upgrade Recommendations & Simulation**: Recommends safest compatible target versions based on semver, release history, CVE remediation, and API compatibility; simulates multi-package upgrades for constraint conflicts before installation; and supports manifest/lockfile backup & rollback.
- **Automated Migration Code Generation & AI Assistance**: Generates unified diffs, updated imports/calls, config changes, and standalone migration scripts (requiring explicit developer approval before modifying files), paired with contextual explanations, confidence scores, and optional LLM backends.
- **Sandboxed Testing & Behavioral Regression Detection**: Runs test suites in isolated virtual environments comparing old vs new dependency versions, and detects runtime output, return type, exception, side-effect, default-argument, numerical precision, and serialization changes.
- **Cross-Language Dependency Analysis**: Supports **Python** (`pyproject.toml`, `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`), **JavaScript/TypeScript** (`package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`), **Java/Gradle/Maven** (`pom.xml`, `build.gradle`, `build.gradle.kts`), **Rust** (`Cargo.toml`, `Cargo.lock`), **Go** (`go.mod`, `go.sum`), and **.NET** (`*.csproj`, `packages.lock.json`).
- **Usage Intelligence, Compatibility Matrix & Health Analytics**: Identifies unused packages, unused imports, redundant libraries, dev bloat, and undeclared transitive imports; evaluates Python interpreter (`Requires-Python`) & OS compatibility matrices; checks maintainer health, repo archival status, and SPDX license compliance.
- **Release-Note & Deprecation Lifecycle Intelligence**: Fetches PyPI/GitHub releases, maps upstream breaking notes to project usages, links official docs/changelogs, and estimates deprecation removal risk.
- **Enterprise Reporting, CI/CD, Watcher & Dashboard**: Exports **Markdown**, **JSON**, **SARIF 2.1.0**, **JUnit XML**, **Mermaid**, **Graphviz DOT**, and interactive **HTML** dashboards; integrates with GitHub Actions, GitLab CI, Jenkins, Azure DevOps, and `pre-commit`; supports Slack/Teams/Email/Webhook notifications, monorepos, `CODEOWNERS` ownership, parallel/cached AST scanning, a centralized multi-repo web dashboard, and an entry-point plugin architecture.

## Installation

```bash
pip install -e .
```

Or install directly from GitHub:

```bash
pip install git+https://github.com/adithyaNeuralLab/DependencyImpact.git
```

## Quick Start (CLI)

```bash
# 1. Capture baseline state, manifest backup & installed API snapshots before upgrading
dependency-impact snapshot .

# 2. Scan for breaking changes, vulnerabilities, licenses & upgrade recommendations
dependency-impact scan . --full --format markdown --output compatibility-report.md

# 3. Compare two manifests or git commits, exporting SARIF or JUnit for CI
dependency-impact scan . --git-base HEAD~1 --format sarif --output dependency-impact.sarif --fail-on-breaking

# 4. Run full security, license, health, usage & Python compatibility matrix audit
dependency-impact audit . --format json

# 5. Generate CycloneDX or SPDX SBOM
dependency-impact sbom . --format cyclonedx --output sbom.cdx.json

# 6. Simulate multi-package upgrade & preview/apply migration patches (requires --yes)
dependency-impact simulate . --upgrade requests==2.32.3 pydantic==2.9.0
dependency-impact migrate .
dependency-impact migrate . --apply --yes

# 7. Compare two package source trees or snapshots directly
dependency-impact diff /path/to/pkg_v1 /path/to/pkg_v2 --package mypkg

# 8. Sandboxed compatibility test comparison & rollback
dependency-impact sandbox . --old-specs "mylib==1.0" --new-specs "mylib==2.0"
dependency-impact rollback .

# 9. Visualize dependency tree or Mermaid call-chain impact
dependency-impact graph . --kind mermaid

# 10. Generate CI/CD config, watch manifests, or launch multi-repo web dashboard
dependency-impact init-hook . --type github-actions
dependency-impact watch . --output .dependency_impact/latest_report.md
dependency-impact dashboard /path/to/repo1 /path/to/repo2 --port 8765
```

## Python API

```python
from dependency_impact import (
    analyze_project,
    generate_migration_plan,
    generate_report,
    generate_sbom,
    parse_project_manifests,
)

report = analyze_project(
    "/path/to/project",
    source_pairs={"mylib": ("/path/to/mylib_v1", "/path/to/mylib_v2")},
    include_security=True,
    include_licenses=True,
    include_recommendations=True,
)
print(generate_report(report, fmt="markdown"))

plan = generate_migration_plan(report)
print(plan.combined_diff)
```

## Configuration (`.dependency_impact.toml` or `[tool.dependency_impact]`)

```toml
ignore_packages = ["legacy-internal"]
ignore_symbols = ["mylib.experimental_*"]
ignore_paths = ["scripts/*"]
parallel = true
max_workers = 4

[policy]
project_license = "MIT"
fail_on_breaking = true
fail_on_cve_severity = "HIGH"
disallowed_licenses = ["AGPL-3.0", "GPL-3.0", "SSPL-1.0"]

[ownership]
"services/payments/*" = "@payments-team"
```

## Extensible Plugin Architecture

Register custom language parsers, registries, API extractors, migration rules, vulnerability databases, CI generators, or policies programmatically via `get_plugin_registry()` or via Python package entry points under the `dependency_impact.plugins` group.

## Development & Testing

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```
