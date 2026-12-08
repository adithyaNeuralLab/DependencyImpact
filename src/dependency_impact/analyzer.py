"""Core impact analyzer matching API changes against project AST usages."""

from __future__ import annotations

import re
from pathlib import Path

from .api_extractor import (
    extract_api_from_installed,
    extract_api_from_source,
    load_api_snapshot,
)
from .ast_scanner import ScanResult, get_transitive_callers, scan_project
from .diff_engine import diff_api_snapshots, extract_deprecations_from_snapshot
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
from .rules import get_matching_rules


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
    # Calls to ClassName(...) invoke ClassName.__init__
    if usage.usage_kind == UsageKind.CALL and change.symbol == f"{usage.symbol}.__init__":
        return True
    # Removed module/class affects sub-symbol usages (e.g. pkg.old_mod.fn)
    if change.change_kind in (ApiChangeKind.REMOVED, ApiChangeKind.DEPRECATED):
        if usage.symbol.startswith(f"{change.symbol}."):
            return True
    return False


def _evaluate_call_compatibility(
    usage: ProjectUsage,
    change: ApiChange,
    new_snapshot: ApiSnapshot | None,
) -> tuple[bool, str, Severity]:
    """Return (is_affected, confidence, effective_severity) for a usage against an ApiChange."""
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
            return True, "high", change.severity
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
        # Check if positional args cover all required parameters in new signature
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
            # Pure keyword call is immune to positional reordering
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
) -> CompatibilityReport:
    """Analyze a project for breaking changes, affected functions, and deprecated APIs.

    Auto-detection order when `dependency_changes` is not explicitly provided:
    1. Compare current project manifests against saved baseline `.dependency_impact/state.json`.
    2. If no baseline exists and `git_base` is set (or git repo is present), compare against git.
    """
    root = Path(project_root).resolve()
    old_snaps = {normalize_package_name(k): v for k, v in (old_snapshots or {}).items()}
    new_snaps = {normalize_package_name(k): v for k, v in (new_snapshots or {}).items()}
    src_pairs = {normalize_package_name(k): v for k, v in (source_pairs or {}).items()}

    # 1. Determine dependency changes
    dep_changes: list[DependencyChange]
    if dependency_changes is not None:
        dep_changes = list(dependency_changes)
    else:
        current_deps = parse_project_manifests(root)
        saved_deps = load_saved_state(root)
        if saved_deps:
            dep_changes = diff_dependencies(saved_deps, current_deps)
        else:
            dep_changes = detect_git_dependency_changes(root, base_ref=git_base or "HEAD~1")

    # 2. Collect API changes for each changed dependency (or all source pairs)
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

        # Apply built-in and custom migration rules
        all_api_changes.extend(
            get_matching_rules(
                dc.package,
                dc.old_version,
                dc.new_version,
                project_root=root,
            )
        )

    # Also handle source_pairs passed without explicit DependencyChange
    for norm, (old_dir, new_dir) in src_pairs.items():
        if any(normalize_package_name(dc.package) == norm for dc in dep_changes):
            continue
        old_snap = extract_api_from_source(old_dir, norm, "old")
        new_snap = extract_api_from_source(new_dir, norm, "new")
        new_snaps[norm] = new_snap
        all_api_changes.extend(diff_api_snapshots(old_snap, new_snap))

    all_api_changes = _dedupe_api_changes(all_api_changes)

    # 3. Scan project AST for usages of target packages
    scan_targets = target_packages if target_packages else None
    scan_res: ScanResult = scan_project(root, target_packages=scan_targets)

    # 4. Match usages against API changes
    findings: list[ImpactFinding] = []
    seen_finding_keys: set[tuple[str, int, str, str]] = set()

    for usage in scan_res.usages:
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
                )
            )

    # Sort findings: breaking first, then warning, then file/line
    sev_rank = {Severity.BREAKING: 0, Severity.WARNING: 1, Severity.INFO: 2}
    findings.sort(key=lambda f: (sev_rank[f.severity], f.file_path, f.line, f.symbol))

    affected_funcs = sorted(
        {
            fn
            for f in findings
            for fn in ([f.affected_function] + f.transitive_callers)
            if fn and fn != "<module>"
        }
    )

    breaking_n = sum(1 for f in findings if f.severity == Severity.BREAKING)
    warning_n = sum(1 for f in findings if f.severity == Severity.WARNING)
    major_bumps = sum(1 for dc in dep_changes if dc.change_type == ChangeType.MAJOR)

    risk_score = min(100, breaking_n * 25 + warning_n * 8 + major_bumps * 5)
    if breaking_n > 0:
        status = "breaking"
    elif warning_n > 0:
        status = "warnings"
    else:
        status = "compatible"

    return CompatibilityReport(
        project_root=str(root),
        dependency_changes=dep_changes,
        api_changes=all_api_changes,
        findings=findings,
        files_scanned=scan_res.files_scanned,
        usages_found=len(scan_res.usages),
        affected_functions=affected_funcs,
        compatibility_status=status,
        risk_score=risk_score,
    )
