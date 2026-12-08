"""Core impact analyzer matching API changes against project AST & semantic usages."""

from __future__ import annotations

import re
from pathlib import Path

from .api_extractor import (
    extract_api_from_installed,
    extract_api_from_source,
    load_api_snapshot,
)
from .ast_scanner import ScanResult, get_transitive_callers, scan_project
from .changelog_intel import enrich_api_changes_with_docs
from .config import DependencyImpactConfig, load_config
from .diff_engine import diff_api_snapshots, extract_deprecations_from_snapshot
from .health_and_supply_chain import audit_licenses
from .history_and_sim import compute_configurable_risk_score, record_scan_history
from .manifest import (
    detect_git_dependency_changes,
    diff_dependencies,
    load_saved_state,
    normalize_package_name,
    parse_project_manifests,
)
from .models import (
    ApiChange,
    ApiChangeKind,
    ApiSnapshot,
    ChangeType,
    CompatibilityReport,
    DependencyChange,
    ImpactFinding,
    ProjectUsage,
    Severity,
    UsageKind,
)
from .performance import scan_project_parallel
from .plugins import DEFAULT_REGISTRY
from .recommender import recommend_upgrades
from .rules import get_matching_rules
from .security import scan_vulnerabilities
from .semantic_analyzer import scan_semantic_patterns


def _build_replacement_snippet(usage: ProjectUsage, change: ApiChange) -> str | None:
    snippet = usage.snippet
    if not snippet:
        return None

    if change.change_kind == ApiChangeKind.PARAM_RENAMED and change.affected_param and change.replacement:
        updated = re.sub(
            rf"\b{re.escape(change.affected_param)}\s*=",
            f"{change.replacement}=",
            snippet,
        )
        if updated != snippet:
            return updated

    if change.change_kind in (ApiChangeKind.RENAMED, ApiChangeKind.DEPRECATED) and change.replacement:
        old_short = change.symbol.rsplit(".", 1)[-1]
        new_short = change.replacement.rsplit(".", 1)[-1]
        if old_short and new_short and old_short != new_short:
            updated = re.sub(rf"\b{re.escape(old_short)}\b", new_short, snippet)
            if updated != snippet:
                return updated

    return None


def _matches_symbol(usage: ProjectUsage, change: ApiChange) -> bool:
    if usage.symbol == change.symbol:
        return True
    if usage.usage_kind == UsageKind.CALL and change.symbol == f"{usage.symbol}.__init__":
        return True
    if change.change_kind in (ApiChangeKind.REMOVED, ApiChangeKind.DEPRECATED):
        if usage.symbol.startswith(f"{change.symbol}."):
            return True
    return False


def _evaluate_call_compatibility(
    usage: ProjectUsage,
    change: ApiChange,
    new_snapshot: ApiSnapshot | None,
) -> tuple[bool, str, Severity]:
    kind = change.change_kind

    if kind in (ApiChangeKind.REMOVED, ApiChangeKind.RENAMED, ApiChangeKind.BEHAVIOR_CHANGED):
        return True, "high", change.severity

    if kind == ApiChangeKind.DEPRECATED:
        return True, "high", change.severity

    if kind == ApiChangeKind.PARAM_RENAMED:
        if usage.usage_kind != UsageKind.CALL:
            return False, "low", change.severity
        if change.affected_param and change.affected_param in usage.keyword_args:
            return True, "high", Severity.BREAKING
        if usage.has_double_star_kwargs:
            return True, "medium", Severity.WARNING
        return False, "low", change.severity

    if kind == ApiChangeKind.PARAM_REMOVED:
        if usage.usage_kind != UsageKind.CALL:
            return False, "low", change.severity
        if change.affected_param and change.affected_param in usage.keyword_args:
            return True, "high", Severity.BREAKING
        if usage.has_double_star_kwargs:
            return True, "medium", Severity.WARNING
        if new_snapshot and change.symbol in new_snapshot.symbols:
            sym = new_snapshot.symbols[change.symbol]
            has_var_pos = any(p.kind == "VAR_POSITIONAL" for p in sym.parameters)
            max_pos = sum(
                1 for p in sym.parameters
                if p.kind in ("POSITIONAL_ONLY", "POSITIONAL_OR_KEYWORD")
            )
            if not has_var_pos and usage.positional_arg_count > max_pos:
                return True, "high", Severity.BREAKING
        return False, "low", change.severity

    if kind == ApiChangeKind.PARAM_REQUIRED_ADDED:
        if usage.usage_kind != UsageKind.CALL:
            return False, "low", change.severity
        if change.affected_param and change.affected_param in usage.keyword_args:
            return False, "high", change.severity
        if usage.has_double_star_kwargs or usage.has_star_args:
            return True, "medium", Severity.WARNING
        if new_snapshot and change.symbol in new_snapshot.symbols:
            sym = new_snapshot.symbols[change.symbol]
            pos_params = [
                p for p in sym.parameters
                if p.kind in ("POSITIONAL_ONLY", "POSITIONAL_OR_KEYWORD")
            ]
            if change.affected_param in {p.name for p in pos_params}:
                idx = next(i for i, p in enumerate(pos_params) if p.name == change.affected_param)
                if usage.positional_arg_count > idx:
                    return False, "high", change.severity
        return True, "high", Severity.BREAKING

    if kind in (ApiChangeKind.SIGNATURE_CHANGED, ApiChangeKind.PARAM_REORDERED):
        if usage.usage_kind != UsageKind.CALL:
            return False, "low", change.severity
        if kind == ApiChangeKind.PARAM_REORDERED and usage.positional_arg_count == 0:
            return False, "high", change.severity
        if change.affected_param and "keyword-only" in change.description:
            if change.affected_param in usage.keyword_args:
                return False, "high", change.severity
            if usage.positional_arg_count == 0 and not usage.has_star_args:
                return False, "medium", change.severity
        if change.affected_param and "positional-only" in change.description:
            if change.affected_param not in usage.keyword_args and not usage.has_double_star_kwargs:
                return False, "high", change.severity
        return True, "medium", change.severity

    return True, "medium", change.severity


def _dedupe_api_changes(changes: list[ApiChange]) -> list[ApiChange]:
    seen: set[tuple[str, str, str, str | None]] = set()
    unique: list[ApiChange] = []
    for c in changes:
        key = (
            normalize_package_name(c.package),
            c.symbol,
            c.change_kind.value,
            c.affected_param,
        )
        if key not in seen:
            seen.add(key)
            unique.append(c)
    return unique


def analyze_project(
    project_root: str | Path,
    dependency_changes: list[DependencyChange] | None = None,
    old_snapshots: dict[str, ApiSnapshot] | None = None,
    new_snapshots: dict[str, ApiSnapshot] | None = None,
    source_pairs: dict[str, tuple[str | Path, str | Path]] | None = None,
    git_base: str | None = None,
    include_installed_deprecations: bool = True,
    include_semantic: bool = True,
    include_security: bool = False,
    include_licenses: bool = False,
    include_recommendations: bool = False,
    record_history: bool = False,
    offline: bool | None = None,
    config: DependencyImpactConfig | None = None,
) -> CompatibilityReport:
    """Analyze a project for breaking changes, affected functions, CVEs, licenses, and fixes."""
    root = Path(project_root).resolve()
    cfg = config or load_config(root)
    is_offline = cfg.offline if offline is None else offline

    old_snaps = {normalize_package_name(k): v for k, v in (old_snapshots or {}).items()}
    new_snaps = {normalize_package_name(k): v for k, v in (new_snapshots or {}).items()}
    src_pairs = {normalize_package_name(k): v for k, v in (source_pairs or {}).items()}

    current_deps = parse_project_manifests(root)

    if dependency_changes is not None:
        dep_changes = list(dependency_changes)
    else:
        saved_deps = load_saved_state(root)
        if saved_deps:
            dep_changes = diff_dependencies(saved_deps, current_deps)
        else:
            dep_changes = detect_git_dependency_changes(root, base_ref=git_base or "HEAD~1")

    dep_changes = [dc for dc in dep_changes if not cfg.is_ignored_package(dc.package)]

    all_api_changes: list[ApiChange] = []
    target_packages: list[str] = [dc.package for dc in dep_changes]
    for k in src_pairs:
        if all(normalize_package_name(p) != k for p in target_packages):
            target_packages.append(k)

    for dc in dep_changes:
        norm = normalize_package_name(dc.package)
        if dc.change_type == ChangeType.REMOVED:
            all_api_changes.append(
                ApiChange(
                    package=dc.package,
                    symbol=dc.package.replace("-", "_"),
                    change_kind=ApiChangeKind.REMOVED,
                    severity=Severity.BREAKING,
                    description=f"Dependency '{dc.package}' ({dc.old_version or 'installed'}) was removed from project manifests.",
                    suggested_fix=f"Remove imports of `{dc.package}` or restore `{dc.package}` in project dependencies.",
                    old_version=dc.old_version,
                    new_version=dc.new_version,
                )
            )
            continue

        old_snap = old_snaps.get(norm) or load_api_snapshot(root, dc.package)
        new_snap = new_snaps.get(norm)

        if norm in src_pairs:
            old_dir, new_dir = src_pairs[norm]
            old_snap = extract_api_from_source(old_dir, dc.package, dc.old_version or "")
            new_snap = extract_api_from_source(new_dir, dc.package, dc.new_version or "")
            new_snaps[norm] = new_snap
        elif new_snap is None:
            installed_snap = extract_api_from_installed(dc.package)
            if installed_snap is not None:
                new_snap = installed_snap
                new_snaps[norm] = new_snap

        if old_snap is not None and new_snap is not None:
            all_api_changes.extend(diff_api_snapshots(old_snap, new_snap))
        elif new_snap is not None and include_installed_deprecations:
            all_api_changes.extend(extract_deprecations_from_snapshot(new_snap))

        all_api_changes.extend(
            get_matching_rules(
                dc.package,
                dc.old_version,
                dc.new_version,
                project_root=root,
            )
        )

    for norm, (old_dir, new_dir) in src_pairs.items():
        if any(normalize_package_name(dc.package) == norm for dc in dep_changes):
            continue
        old_snap = extract_api_from_source(old_dir, norm, "old")
        new_snap = extract_api_from_source(new_dir, norm, "new")
        new_snaps[norm] = new_snap
        all_api_changes.extend(diff_api_snapshots(old_snap, new_snap))

    # Plugin migration rules
    for p_rule in DEFAULT_REGISTRY.migration_rules:
        if isinstance(p_rule, ApiChange):
            all_api_changes.append(p_rule)

    all_api_changes = [
        c for c in _dedupe_api_changes(all_api_changes) if not cfg.is_ignored_symbol(c.symbol)
    ]

    if not is_offline and all_api_changes:
        enrich_api_changes_with_docs(all_api_changes, offline=False)

    scan_targets = target_packages if target_packages else None
    if cfg.parallel:
        scan_res: ScanResult = scan_project_parallel(
            root, target_packages=scan_targets, max_workers=cfg.max_workers, use_cache=True
        )
    else:
        scan_res = scan_project(root, target_packages=scan_targets)

    all_usages = list(scan_res.usages)
    if include_semantic:
        all_usages.extend(scan_semantic_patterns(root, target_packages=scan_targets))

    findings: list[ImpactFinding] = []
    seen_finding_keys: set[tuple[str, int, str, str]] = set()

    for usage in all_usages:
        if cfg.is_ignored_path(usage.file_path):
            continue
        usage_norm = normalize_package_name(usage.package)
        new_snap = new_snaps.get(usage_norm)

        for change in all_api_changes:
            if normalize_package_name(change.package) != usage_norm:
                continue
            if not _matches_symbol(usage, change):
                continue

            affected, confidence, effective_sev = _evaluate_call_compatibility(
                usage, change, new_snap
            )
            if not affected:
                continue

            dedupe_key = (usage.file_path, usage.line, change.symbol, change.change_kind.value)
            if dedupe_key in seen_finding_keys:
                continue
            seen_finding_keys.add(dedupe_key)

            enclosing = usage.qualified_enclosing
            callers = (
                get_transitive_callers(enclosing, scan_res.reverse_call_graph)
                if enclosing != "<module>"
                else []
            )

            findings.append(
                ImpactFinding(
                    package=change.package,
                    symbol=change.symbol,
                    severity=effective_sev,
                    change_kind=change.change_kind,
                    file_path=usage.file_path,
                    line=usage.line,
                    affected_function=enclosing,
                    transitive_callers=callers,
                    description=change.description,
                    suggested_fix=change.suggested_fix,
                    code_snippet=usage.snippet,
                    replacement_snippet=_build_replacement_snippet(usage, change),
                    confidence=confidence,
                    owner=cfg.get_owner(usage.file_path, change.package),
                    doc_url=change.doc_url,
                )
            )

    sev_rank = {
        Severity.CRITICAL: 0,
        Severity.BREAKING: 1,
        Severity.HIGH: 2,
        Severity.WARNING: 3,
        Severity.MEDIUM: 4,
        Severity.LOW: 5,
        Severity.INFO: 6,
    }
    findings.sort(key=lambda f: (sev_rank.get(f.severity, 9), f.file_path, f.line, f.symbol))

    affected_funcs = sorted(
        {
            fn
            for f in findings
            for fn in ([f.affected_function] + f.transitive_callers)
            if fn and fn != "<module>"
        }
    )

    vulns = (
        scan_vulnerabilities(current_deps, project_root=root, offline=is_offline)
        if include_security and current_deps
        else []
    )
    licenses = (
        audit_licenses(current_deps, policy=cfg.policy)
        if include_licenses and current_deps
        else []
    )
    used_by_pkg: dict[str, set[str]] = {}
    for u in all_usages:
        used_by_pkg.setdefault(normalize_package_name(u.package), set()).add(u.symbol)
    recs = (
        recommend_upgrades(
            current_deps,
            vulnerabilities=vulns,
            project_root=root,
            offline=is_offline,
            used_symbols_by_pkg=used_by_pkg,
        )
        if include_recommendations and current_deps
        else []
    )

    report = CompatibilityReport(
        project_root=str(root),
        dependency_changes=dep_changes,
        api_changes=all_api_changes,
        findings=findings,
        vulnerabilities=vulns,
        license_findings=licenses,
        recommendations=recs,
        files_scanned=scan_res.files_scanned,
        usages_found=len(all_usages),
        affected_functions=affected_funcs,
    )

    risk_score, risk_breakdown = compute_configurable_risk_score(
        report,
        weights=cfg.risk_weights,
        critical_packages=cfg.policy.critical_packages,
    )
    report.risk_score = risk_score
    report.risk_breakdown = risk_breakdown

    has_crit_cve = any(v.severity.upper() in ("CRITICAL", "HIGH") for v in vulns)
    has_bad_lic = any(l.status == "incompatible" for l in licenses)
    if report.breaking_count > 0 or has_crit_cve or has_bad_lic:
        report.compatibility_status = "breaking"
    elif report.warning_count > 0 or vulns:
        report.compatibility_status = "warnings"
    else:
        report.compatibility_status = "compatible"

    if record_history:
        report.metadata["history"] = record_scan_history(root, report)

    return report
