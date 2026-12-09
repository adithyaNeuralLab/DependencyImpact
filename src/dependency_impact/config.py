"""Configuration, ignore rules, policies, monorepo & ownership mapping."""

from __future__ import annotations

import fnmatch
import json
try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
    import tomli as tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .manifest import normalize_package_name


@dataclass
class RiskWeights:
    """Configurable weights for risk scoring."""

    breaking_finding: int = 25
    warning_finding: int = 8
    major_version_bump: int = 5
    critical_cve: int = 30
    high_cve: int = 20
    medium_cve: int = 10
    transitive_caller_weight: int = 3
    incompatible_license: int = 20
    dependency_criticality_multiplier: float = 1.0


@dataclass
class PolicyConfig:
    """CI/Compatibility policy configuration."""

    fail_on_breaking: bool = True
    fail_on_severity: str = "breaking"  # critical, breaking, high, warning
    fail_on_cve_severity: str = "HIGH"  # CRITICAL, HIGH, MEDIUM, LOW
    fail_on_incompatible_license: bool = True
    project_license: str = "MIT"
    disallowed_licenses: list[str] = field(
        default_factory=lambda: ["AGPL-3.0", "GPL-3.0", "SSPL-1.0"]
    )
    allowed_licenses: list[str] = field(default_factory=list)
    critical_packages: list[str] = field(default_factory=list)


@dataclass
class DependencyImpactConfig:
    """Top-level configuration loaded from .dependency_impact.toml or pyproject.toml."""

    ignore_packages: list[str] = field(default_factory=list)
    ignore_symbols: list[str] = field(default_factory=list)
    ignore_paths: list[str] = field(default_factory=list)
    min_severity: str = "info"
    offline: bool = False
    parallel: bool = True
    max_workers: int = 4
    monorepo_workspaces: list[str] = field(default_factory=list)
    ownership: dict[str, str] = field(default_factory=dict)  # pattern -> team/owner
    risk_weights: RiskWeights = field(default_factory=RiskWeights)
    policy: PolicyConfig = field(default_factory=PolicyConfig)
    notifications: dict[str, Any] = field(default_factory=dict)

    def is_ignored_package(self, package: str) -> bool:
        norm = normalize_package_name(package)
        return any(normalize_package_name(p) == norm for p in self.ignore_packages)

    def is_ignored_symbol(self, symbol: str) -> bool:
        return any(fnmatch.fnmatch(symbol, pat) for pat in self.ignore_symbols)

    def is_ignored_path(self, rel_path: str) -> bool:
        return any(fnmatch.fnmatch(rel_path, pat) for pat in self.ignore_paths)

    def get_owner(self, file_path: str, package: str = "") -> str | None:
        if package:
            norm = normalize_package_name(package)
            for key, owner in self.ownership.items():
                if normalize_package_name(key) == norm:
                    return owner
        for pattern, owner in self.ownership.items():
            if fnmatch.fnmatch(file_path, pattern):
                return owner
        return None


def _parse_codeowners(project_root: Path) -> dict[str, str]:
    ownership: dict[str, str] = {}
    for candidate in (
        project_root / "CODEOWNERS",
        project_root / ".github" / "CODEOWNERS",
        project_root / "docs" / "CODEOWNERS",
    ):
        if candidate.is_file():
            try:
                for line in candidate.read_text(encoding="utf-8").splitlines():
                    line = line.split("#", 1)[0].strip()
                    if not line:
                        continue
                    parts = line.split()
                    if len(parts) >= 2:
                        pat = parts[0].lstrip("/")
                        ownership[pat] = " ".join(parts[1:])
            except OSError:
                pass
            break
    return ownership


def load_config(project_root: str | Path) -> DependencyImpactConfig:
    """Load configuration from .dependency_impact.toml, pyproject.toml, or JSON."""
    root = Path(project_root).resolve()
    raw: dict[str, Any] = {}

    toml_cfg = root / ".dependency_impact.toml"
    json_cfg = root / ".dependency_impact" / "config.json"
    pyproject = root / "pyproject.toml"

    if toml_cfg.is_file():
        try:
            raw = tomllib.loads(toml_cfg.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            raw = {}
    elif json_cfg.is_file():
        try:
            raw = json.loads(json_cfg.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            raw = {}
    elif pyproject.is_file():
        try:
            py_data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            raw = py_data.get("tool", {}).get("dependency_impact", {}) or {}
        except (OSError, tomllib.TOMLDecodeError):
            raw = {}

    weights_raw = raw.get("risk_weights", {})
    policy_raw = raw.get("policy", {})

    ownership = _parse_codeowners(root)
    ownership.update(raw.get("ownership", {}) or {})

    return DependencyImpactConfig(
        ignore_packages=list(raw.get("ignore_packages", [])),
        ignore_symbols=list(raw.get("ignore_symbols", [])),
        ignore_paths=list(raw.get("ignore_paths", [])),
        min_severity=str(raw.get("min_severity", "info")),
        offline=bool(raw.get("offline", False)),
        parallel=bool(raw.get("parallel", True)),
        max_workers=int(raw.get("max_workers", 4)),
        monorepo_workspaces=list(raw.get("monorepo_workspaces", [])),
        ownership=ownership,
        risk_weights=RiskWeights(
            **{k: v for k, v in weights_raw.items() if k in RiskWeights.__dataclass_fields__}
        ),
        policy=PolicyConfig(
            **{k: v for k, v in policy_raw.items() if k in PolicyConfig.__dataclass_fields__}
        ),
        notifications=dict(raw.get("notifications", {}) or {}),
    )


def discover_monorepo_workspaces(
    project_root: str | Path, config: DependencyImpactConfig | None = None
) -> list[Path]:
    """Discover sub-packages / workspaces in a monorepo."""
    root = Path(project_root).resolve()
    cfg = config or load_config(root)
    workspaces: list[Path] = []

    if cfg.monorepo_workspaces:
        for pattern in cfg.monorepo_workspaces:
            for p in sorted(root.glob(pattern)):
                if p.is_dir() and p not in workspaces:
                    workspaces.append(p)
        return workspaces

    # Auto-detect common monorepo layouts: packages/*, services/*, apps/*, libs/*
    manifest_markers = {
        "pyproject.toml",
        "requirements.txt",
        "package.json",
        "Cargo.toml",
        "go.mod",
        "pom.xml",
        "build.gradle",
    }
    for container in ("packages", "services", "apps", "libs", "modules"):
        cdir = root / container
        if cdir.is_dir():
            for child in sorted(cdir.iterdir()):
                if child.is_dir() and any((child / m).is_file() for m in manifest_markers):
                    workspaces.append(child)

    # Also check npm/yarn workspaces from root package.json
    pkg_json = root / "package.json"
    if pkg_json.is_file():
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8"))
            ws = data.get("workspaces", [])
            if isinstance(ws, dict):
                ws = ws.get("packages", [])
            if isinstance(ws, list):
                for pat in ws:
                    for p in sorted(root.glob(str(pat))):
                        if p.is_dir() and p not in workspaces:
                            workspaces.append(p)
        except (OSError, json.JSONDecodeError):
            pass

    return workspaces
