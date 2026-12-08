"""Configurable risk scoring, historical tracking, upgrade simulation, and rollback."""

from __future__ import annotations

import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .compat_matrix import check_python_specifier
from .config import DependencyImpactConfig, RiskWeights
from .manifest import (
    STATE_DIR_NAME,
    classify_version_change,
    discover_manifests,
    normalize_package_name,
    parse_project_manifests,
)
from .models import (
    ChangeType,
    CompatibilityReport,
    DependencyChange,
    Severity,
)
from .rules import get_matching_rules

HISTORY_FILE_NAME = "history.json"
LOCK_BACKUP_DIR = "lock_backups"


def compute_configurable_risk_score(
    report: CompatibilityReport,
    weights: RiskWeights | None = None,
    critical_packages: list[str] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Compute weighted risk score and detailed breakdown."""
    w = weights or RiskWeights()
    crit_set = {normalize_package_name(p) for p in (critical_packages or [])}

    breaking_pts = 0
    warning_pts = 0
    transitive_pts = 0
    for f in report.findings:
        mult = (
            w.dependency_criticality_multiplier
            if normalize_package_name(f.package) in crit_set
            else 1.0
        )
        if f.severity in (Severity.BREAKING, Severity.CRITICAL, Severity.HIGH):
            breaking_pts += int(w.breaking_finding * mult)
        elif f.severity in (Severity.WARNING, Severity.MEDIUM):
            warning_pts += int(w.warning_finding * mult)
        transitive_pts += len(f.transitive_callers) * w.transitive_caller_weight

    major_pts = sum(
        w.major_version_bump
        for dc in report.dependency_changes
        if dc.change_type == ChangeType.MAJOR
    )

    vuln_pts = 0
    for v in report.vulnerabilities:
        sev = v.severity.upper()
        if sev == "CRITICAL":
            vuln_pts += w.critical_cve
        elif sev == "HIGH":
            vuln_pts += w.high_cve
        elif sev == "MEDIUM":
            vuln_pts += w.medium_cve
        else:
            vuln_pts += 3

    lic_pts = sum(
        w.incompatible_license
        for lic in report.license_findings
        if lic.status == "incompatible"
    )

    total = min(100, breaking_pts + warning_pts + transitive_pts + major_pts + vuln_pts + lic_pts)
    breakdown = {
        "breaking_api": breaking_pts,
        "warnings_deprecations": warning_pts,
        "transitive_callers": transitive_pts,
        "major_bumps": major_pts,
        "vulnerabilities": vuln_pts,
        "licenses": lic_pts,
        "total": total,
    }
    return total, breakdown


def record_scan_history(
    project_root: str | Path, report: CompatibilityReport
) -> dict[str, Any]:
    """Append scan summary to .dependency_impact/history.json and compute trend metrics."""
    root = Path(project_root).resolve()
    hist_path = root / STATE_DIR_NAME / HISTORY_FILE_NAME
    history: list[dict[str, Any]] = []
    if hist_path.is_file():
        try:
            history = json.loads(hist_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            history = []

    entry = {
        "timestamp": report.generated_at,
        "status": report.compatibility_status,
        "risk_score": report.risk_score,
        "breaking_count": report.breaking_count,
        "warning_count": report.warning_count,
        "vulnerability_count": len(report.vulnerabilities),
        "packages_changed": [dc.package for dc in report.dependency_changes],
        "failing_packages": sorted(
            {
                f.package
                for f in report.findings
                if f.severity in (Severity.BREAKING, Severity.CRITICAL, Severity.HIGH)
            }
        ),
        "finding_signatures": sorted(
            {f"{f.file_path}:{f.symbol}:{f.change_kind.value}" for f in report.findings}
        ),
    }

    prev = history[-1] if history else None
    history.append(entry)
    hist_path.parent.mkdir(parents=True, exist_ok=True)
    hist_path.write_text(json.dumps(history[-100:], indent=2), encoding="utf-8")

    # Compute comparison vs previous scan & repeat offenders
    repeat_failures: dict[str, int] = {}
    for h in history:
        for pkg in h.get("failing_packages", []):
            repeat_failures[pkg] = repeat_failures.get(pkg, 0) + 1

    recurring: list[str] = []
    resolved: list[str] = []
    if prev:
        prev_sigs = set(prev.get("finding_signatures", []))
        curr_sigs = set(entry["finding_signatures"])
        recurring = sorted(prev_sigs & curr_sigs)
        resolved = sorted(prev_sigs - curr_sigs)

    return {
        "total_scans": len(history),
        "previous_risk_score": prev.get("risk_score") if prev else None,
        "risk_delta": (entry["risk_score"] - prev["risk_score"]) if prev else 0,
        "recurring_issues": recurring,
        "resolved_since_last_scan": resolved,
        "repeat_offender_packages": sorted(
            [{"package": k, "failure_scans": v} for k, v in repeat_failures.items()],
            key=lambda x: -x["failure_scans"],
        ),
    }


def simulate_upgrade(
    project_root: str | Path,
    proposed_upgrades: dict[str, str],
    extra_constraints: dict[str, dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Simulate upgrading multiple packages together and detect constraint conflicts & impacts."""
    root = Path(project_root).resolve()
    current_deps = parse_project_manifests(root)

    simulated_changes: list[DependencyChange] = []
    target_versions: dict[str, str] = {
        norm: spec.pinned_version for norm, spec in current_deps.items() if spec.pinned_version
    }

    for pkg, new_ver in proposed_upgrades.items():
        norm = normalize_package_name(pkg)
        old_spec = current_deps.get(norm)
        old_ver = old_spec.pinned_version if old_spec else None
        target_versions[norm] = new_ver
        simulated_changes.append(
            DependencyChange(
                package=old_spec.name if old_spec else pkg,
                old_version=old_ver,
                new_version=new_ver,
                change_type=classify_version_change(old_ver, new_ver),
                source_file="simulation",
            )
        )

    # Detect constraint conflicts between packages (from installed metadata + extra_constraints)
    conflicts: list[dict[str, str]] = []
    constraints_map: dict[str, dict[str, str]] = dict(extra_constraints or {})

    for norm, target_ver in target_versions.items():
        # Check rules for each upgrade
        pass

    for pkg_a, reqs in constraints_map.items():
        for dep_pkg, spec_str in reqs.items():
            dep_norm = normalize_package_name(dep_pkg)
            if dep_norm in target_versions:
                if not check_python_specifier(spec_str, target_versions[dep_norm]):
                    conflicts.append(
                        {
                            "requiring_package": pkg_a,
                            "dependency": dep_pkg,
                            "required_spec": spec_str,
                            "simulated_version": target_versions[dep_norm],
                        }
                    )

    # Check manifest specifiers vs proposed upgrades (e.g. tight upper bound `<2.0`)
    for norm, new_ver in proposed_upgrades.items():
        n = normalize_package_name(norm)
        if n in current_deps and current_deps[n].version_spec:
            spec_str = current_deps[n].version_spec
            # Only flag upper bound conflicts like <2.0 or ~=1.10
            for clause in spec_str.split(","):
                clause = clause.strip()
                if clause.startswith(("<", "<=", "~=")) and not check_python_specifier(clause, new_ver):
                    conflicts.append(
                        {
                            "requiring_package": current_deps[n].source or "manifest",
                            "dependency": current_deps[n].name,
                            "required_spec": clause,
                            "simulated_version": new_ver,
                        }
                    )

    # Predict breaking rules
    predicted_rules = []
    for dc in simulated_changes:
        for r in get_matching_rules(dc.package, dc.old_version, dc.new_version, project_root=root):
            predicted_rules.append(r.to_dict())

    return {
        "simulated_upgrades": proposed_upgrades,
        "dependency_changes": [c.to_dict() for c in simulated_changes],
        "constraint_conflicts": conflicts,
        "predicted_api_changes": predicted_rules,
        "safe_to_proceed": len(conflicts) == 0 and not any(
            r["severity"] in ("breaking", "critical", "high") for r in predicted_rules
        ),
    }


def backup_manifests(project_root: str | Path, label: str = "") -> Path:
    """Save a timestamped backup of project manifests and lockfiles for rollback."""
    root = Path(project_root).resolve()
    stamp = label or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_dir = root / STATE_DIR_NAME / LOCK_BACKUP_DIR / stamp
    backup_dir.mkdir(parents=True, exist_ok=True)

    for manifest in discover_manifests(root):
        rel = manifest.relative_to(root)
        dest = backup_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(manifest, dest)

    return backup_dir


def rollback_manifests(
    project_root: str | Path, backup_dir: str | Path | None = None
) -> dict[str, Any]:
    """Restore manifests/lockfiles from the latest (or specified) backup snapshot."""
    root = Path(project_root).resolve()
    backups_root = root / STATE_DIR_NAME / LOCK_BACKUP_DIR
    if backup_dir is None:
        if not backups_root.is_dir():
            return {"restored": [], "error": "No manifest backups found."}
        candidates = sorted(p for p in backups_root.iterdir() if p.is_dir())
        if not candidates:
            return {"restored": [], "error": "No manifest backups found."}
        chosen = candidates[-1]
    else:
        chosen = Path(backup_dir).resolve()

    restored: list[str] = []
    for f in chosen.rglob("*"):
        if f.is_file():
            rel = f.relative_to(chosen)
            dest = root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(f, dest)
            restored.append(rel.as_posix())

    return {
        "backup_used": str(chosen),
        "restored": restored,
        "recommendation": "Re-install dependencies from the restored lockfile/manifest (e.g. `pip install -r requirements.txt`).",
    }
