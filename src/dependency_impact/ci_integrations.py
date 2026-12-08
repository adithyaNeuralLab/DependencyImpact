"""Automated CI/CD integrations and policy evaluation."""

from __future__ import annotations

from pathlib import Path

from .config import PolicyConfig
from .models import CompatibilityReport, Severity


def evaluate_policy(
    report: CompatibilityReport, policy: PolicyConfig | None = None
) -> tuple[bool, list[str]]:
    """Evaluate a report against CI blocking policies. Returns (passed, violations)."""
    pol = policy or PolicyConfig()
    violations: list[str] = []

    if pol.fail_on_breaking and report.breaking_count > 0:
        violations.append(
            f"Policy violation: {report.breaking_count} breaking API change(s) detected."
        )

    if pol.fail_on_severity == "warning" and report.warning_count > 0:
        violations.append(
            f"Policy violation: {report.warning_count} warning(s) detected."
        )

    sev_rank = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 0}
    thresh = sev_rank.get(pol.fail_on_cve_severity.upper(), 2)
    blocking_cves = [
        v for v in report.vulnerabilities if sev_rank.get(v.severity.upper(), 0) >= thresh
    ]
    if blocking_cves:
        violations.append(
            f"Policy violation: {len(blocking_cves)} vulnerability/vulnerabilities >= {pol.fail_on_cve_severity}."
        )

    if pol.fail_on_incompatible_license:
        bad_lics = [l for l in report.license_findings if l.status == "incompatible"]
        if bad_lics:
            violations.append(
                f"Policy violation: {len(bad_lics)} incompatible license(s) detected."
            )

    return len(violations) == 0, violations


def generate_ci_config(
    project_root: str | Path, provider: str
) -> Path:
    """Generate CI/CD configuration for GitHub Actions, GitLab CI, Jenkins, Azure DevOps, or pre-commit."""
    root = Path(project_root).resolve()
    prov = provider.lower()

    if prov in ("github", "github-action", "github-actions"):
        out = root / ".github" / "workflows" / "dependency-impact.yml"
        content = """name: DependencyImpact Check
on:
  pull_request:
    paths:
      - 'pyproject.toml'
      - 'requirements*.txt'
      - 'package*.json'
      - 'Cargo.*'
      - 'go.mod'
jobs:
  dependency-impact:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 2
      - uses: actions/setup-python@v5
        with:
          python-version: '3.11'
      - run: pip install DependencyImpact
      - run: dependency-impact scan . --git-base HEAD~1 --format sarif --output dependency-impact.sarif --fail-on-breaking
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: dependency-impact.sarif
"""
    elif prov in ("gitlab", "gitlab-ci"):
        out = root / ".gitlab-ci.yml"
        content = """dependency_impact_check:
  image: python:3.11
  stage: test
  script:
    - pip install DependencyImpact
    - dependency-impact scan . --git-base HEAD~1 --format junit --output gl-dependency-impact.xml --fail-on-breaking
  artifacts:
    when: always
    reports:
      junit: gl-dependency-impact.xml
  rules:
    - changes:
        - pyproject.toml
        - requirements*.txt
        - package*.json
"""
    elif prov == "jenkins":
        out = root / "Jenkinsfile"
        content = """pipeline {
  agent any
  stages {
    stage('DependencyImpact Scan') {
      steps {
        sh 'pip install DependencyImpact'
        sh 'dependency-impact scan . --git-base HEAD~1 --format junit --output dependency-impact-junit.xml --fail-on-breaking'
      }
      post {
        always {
          junit 'dependency-impact-junit.xml'
        }
      }
    }
  }
}
"""
    elif prov in ("azure", "azure-devops"):
        out = root / "azure-pipelines.yml"
        content = """trigger:
  paths:
    include:
      - pyproject.toml
      - requirements*.txt
pool:
  vmImage: 'ubuntu-latest'
steps:
  - task: UsePythonVersion@0
    inputs:
      versionSpec: '3.11'
  - script: |
      pip install DependencyImpact
      dependency-impact scan . --git-base HEAD~1 --format junit --output $(Build.ArtifactStagingDirectory)/depimpact.xml --fail-on-breaking
    displayName: 'Run DependencyImpact Compatibility Check'
  - task: PublishTestResults@2
    condition: always()
    inputs:
      testResultsFormat: 'JUnit'
      testResultsFiles: '$(Build.ArtifactStagingDirectory)/depimpact.xml'
"""
    elif prov in ("pre-commit", "precommit"):
        out = root / ".pre-commit-config.yaml"
        content = """repos:
  - repo: local
    hooks:
      - id: dependency-impact
        name: DependencyImpact Compatibility Check
        entry: dependency-impact scan . --fail-on-breaking
        language: system
        files: '(pyproject\\.toml|requirements.*\\.txt|package\\.json|Cargo\\.toml|go\\.mod)$'
        pass_filenames: false
"""
    else:
        raise ValueError(
            f"Unsupported CI provider: {provider}. Choose github-actions, gitlab, jenkins, azure-devops, or pre-commit."
        )

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(content, encoding="utf-8")
    return out
