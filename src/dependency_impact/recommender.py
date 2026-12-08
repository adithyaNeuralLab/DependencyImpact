"""Automated dependency upgrade recommendations based on safety, CVEs, and API compat."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from pathlib import Path

from .manifest import classify_version_change, normalize_package_name
from .models import ChangeType, DependencySpec, UpgradeRecommendation, VulnerabilityFinding
from .rules import get_matching_rules


def _ver_key(ver: str) -> tuple[int, ...]:
    nums: list[int] = []
    for part in ver.split("."):
        m = re.match(r"^(\d+)", part)
        if m:
            nums.append(int(m.group(1)))
        else:
            break
    return tuple(nums)


def _is_prerelease(ver: str) -> bool:
    return bool(re.search(r"(a|b|rc|dev|alpha|beta)\d*", ver, re.IGNORECASE))


def _fetch_pypi_versions(package: str, timeout: float = 5.0) -> tuple[str, list[str]]:
    req = urllib.request.Request(
        f"https://pypi.org/pypi/{package}/json",
        headers={"User-Agent": "DependencyImpact/1.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    latest = str(data.get("info", {}).get("version", ""))
    releases = data.get("releases", {})
    valid: list[str] = []
    for ver, files in releases.items():
        if _is_prerelease(ver) or not files:
            continue
        if all(bool(f.get("yanked")) for f in files):
            continue
        valid.append(ver)
    valid.sort(key=_ver_key)
    return latest, valid


def recommend_upgrades(
    deps: dict[str, DependencySpec],
    vulnerabilities: list[VulnerabilityFinding] | None = None,
    project_root: Path | None = None,
    offline: bool = False,
    used_symbols_by_pkg: dict[str, set[str]] | None = None,
) -> list[UpgradeRecommendation]:
    """Recommend safest compatible package versions considering semver, CVEs, and breaking APIs."""
    vulns_by_pkg: dict[str, list[VulnerabilityFinding]] = {}
    for v in vulnerabilities or []:
        vulns_by_pkg.setdefault(normalize_package_name(v.package), []).append(v)

    recommendations: list[UpgradeRecommendation] = []
    used_syms = used_symbols_by_pkg or {}

    for norm, spec in sorted(deps.items()):
        current = spec.pinned_version or ""
        pkg_vulns = vulns_by_pkg.get(norm, [])
        fixed_candidates: list[str] = []
        for v in pkg_vulns:
            fixed_candidates.extend(v.fixed_versions)

        latest = current
        all_versions: list[str] = []
        if not offline:
            try:
                latest, all_versions = _fetch_pypi_versions(spec.name)
            except (urllib.error.URLError, OSError, ValueError):
                pass

        if not all_versions and fixed_candidates:
            all_versions = sorted(set(fixed_candidates), key=_ver_key)
            latest = all_versions[-1]

        if not all_versions and not current:
            continue

        curr_key = _ver_key(current) if current else ()
        curr_major = curr_key[0] if curr_key else None

        # Candidate versions newer than current
        newer = [v for v in all_versions if not curr_key or _ver_key(v) > curr_key]
        if not newer:
            continue

        # Prefer highest version in the same major series first (minimal breaking risk)
        same_major = [v for v in newer if curr_major is not None and _ver_key(v)[0] == curr_major]

        # Check if same_major fixes all CVEs
        def _fixes_vulns(cand: str) -> list[str]:
            ck = _ver_key(cand)
            fixed_ids: list[str] = []
            for v in pkg_vulns:
                if any(_ver_key(fv) <= ck for fv in v.fixed_versions):
                    fixed_ids.append(v.advisory_id)
            return fixed_ids

        chosen = same_major[-1] if same_major else newer[-1]
        if pkg_vulns and same_major:
            # If same_major doesn't fix CVEs, check if newer major does
            if len(_fixes_vulns(same_major[-1])) < len(pkg_vulns) and len(_fixes_vulns(newer[-1])) > len(_fixes_vulns(same_major[-1])):
                chosen = newer[-1]

        # Count known breaking rules affecting project's used symbols
        rules = get_matching_rules(spec.name, current, chosen, project_root=project_root)
        pkg_used = used_syms.get(norm, set())
        breaking_count = 0
        for r in rules:
            if not pkg_used or any(u == r.symbol or u.startswith(r.symbol + ".") for u in pkg_used):
                if r.severity.value in ("breaking", "critical", "high"):
                    breaking_count += 1

        chg_type = classify_version_change(current or None, chosen)
        safety = 95 if chg_type == ChangeType.PATCH else (85 if chg_type == ChangeType.MINOR else 60)
        safety = max(10, safety - breaking_count * 15)

        fixed_ids = _fixes_vulns(chosen)
        reason_parts = [f"{chg_type.value} upgrade from {current or 'unpinned'} to {chosen}"]
        if fixed_ids:
            reason_parts.append(f"resolves {len(fixed_ids)} advisory/advisories ({', '.join(fixed_ids[:3])})")
        if breaking_count == 0:
            reason_parts.append("no known breaking API rules impact current usages")
        else:
            reason_parts.append(f"{breaking_count} potential breaking API impact(s) detected")

        recommendations.append(
            UpgradeRecommendation(
                package=spec.name,
                current_version=current or "unpinned",
                recommended_version=chosen,
                latest_version=latest or chosen,
                safety_score=safety,
                reason="; ".join(reason_parts) + ".",
                fixes_vulnerabilities=fixed_ids,
                estimated_breaking_changes=breaking_count,
            )
        )

    return recommendations
