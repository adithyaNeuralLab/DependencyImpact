"""Compare API snapshots to detect breaking changes, signature shifts, and deprecations."""

from __future__ import annotations

import difflib

from .models import (
    ApiChange,
    ApiChangeKind,
    ApiSnapshot,
    ParameterSpec,
    Severity,
    SymbolSpec,
)


def format_signature(symbol: SymbolSpec) -> str:
    """Format a human-readable Python signature string for a SymbolSpec."""
    if symbol.kind not in ("function", "method"):
        return symbol.qualname
    parts: list[str] = []
    inserted_kw_sep = False
    has_var_pos = any(p.kind == "VAR_POSITIONAL" for p in symbol.parameters)
    pos_only_seen = False

    for i, p in enumerate(symbol.parameters):
        if p.kind == "POSITIONAL_ONLY":
            pos_only_seen = True
        elif pos_only_seen:
            parts.append("/")
            pos_only_seen = False

        if p.kind == "KEYWORD_ONLY" and not inserted_kw_sep and not has_var_pos:
            parts.append("*")
            inserted_kw_sep = True

        prefix = ""
        if p.kind == "VAR_POSITIONAL":
            prefix = "*"
            inserted_kw_sep = True
        elif p.kind == "VAR_KEYWORD":
            prefix = "**"

        seg = f"{prefix}{p.name}"
        if p.annotation:
            seg += f": {p.annotation}"
        if p.has_default and p.default_repr is not None:
            seg += f" = {p.default_repr}"
        parts.append(seg)

    if pos_only_seen:
        parts.append("/")

    ret = f" -> {symbol.return_annotation}" if symbol.return_annotation else ""
    return f"{symbol.qualname}({', '.join(parts)}){ret}"


def _parent_namespace(qualname: str) -> str:
    return qualname.rsplit(".", 1)[0] if "." in qualname else ""


def _short_name(qualname: str) -> str:
    return qualname.rsplit(".", 1)[-1]


def _find_rename_candidate(
    removed_qual: str,
    removed_sym: SymbolSpec,
    added_in_ns: dict[str, SymbolSpec],
) -> str | None:
    short_old = _short_name(removed_qual)
    best_match: str | None = None
    best_ratio = 0.65

    for cand_qual, cand_sym in added_in_ns.items():
        if cand_sym.kind != removed_sym.kind:
            continue
        short_new = _short_name(cand_qual)
        ratio = difflib.SequenceMatcher(None, short_old.lower(), short_new.lower()).ratio()
        if ratio > best_ratio:
            best_ratio = ratio
            best_match = cand_qual
    return best_match


def _compare_signatures(
    package: str,
    old_sym: SymbolSpec,
    new_sym: SymbolSpec,
    old_version: str,
    new_version: str,
) -> list[ApiChange]:
    changes: list[ApiChange] = []
    old_sig = format_signature(old_sym)
    new_sig = format_signature(new_sym)

    old_params = {p.name: p for p in old_sym.parameters}
    new_params = {p.name: p for p in new_sym.parameters}
    new_has_kwargs = any(p.kind == "VAR_KEYWORD" for p in new_sym.parameters)
    new_has_varargs = any(p.kind == "VAR_POSITIONAL" for p in new_sym.parameters)

    # Positional parameter lists (excluding *args/**kwargs)
    old_pos = [
        p for p in old_sym.parameters if p.kind in ("POSITIONAL_ONLY", "POSITIONAL_OR_KEYWORD")
    ]
    new_pos = [
        p for p in new_sym.parameters if p.kind in ("POSITIONAL_ONLY", "POSITIONAL_OR_KEYWORD")
    ]

    removed_names = [
        p.name for p in old_sym.parameters
        if p.name not in new_params and p.kind not in ("VAR_POSITIONAL", "VAR_KEYWORD")
    ]
    added_names = [
        p.name for p in new_sym.parameters
        if p.name not in old_params and p.kind not in ("VAR_POSITIONAL", "VAR_KEYWORD")
    ]

    # Detect single-position parameter renames (same index, removed + added)
    renamed_map: dict[str, str] = {}
    for idx, old_p in enumerate(old_pos):
        if old_p.name in removed_names and idx < len(new_pos):
            cand = new_pos[idx]
            if cand.name in added_names:
                renamed_map[old_p.name] = cand.name

    for old_name, new_name in renamed_map.items():
        changes.append(
            ApiChange(
                package=package,
                symbol=old_sym.qualname,
                change_kind=ApiChangeKind.PARAM_RENAMED,
                severity=Severity.BREAKING,
                description=f"Parameter '{old_name}' in '{old_sym.qualname}' was renamed to '{new_name}'.",
                old_signature=old_sig,
                new_signature=new_sig,
                suggested_fix=f"Update keyword argument `{old_name}=...` to `{new_name}=...` in calls to `{old_sym.qualname}`.",
                replacement=new_name,
                affected_param=old_name,
                old_version=old_version,
                new_version=new_version,
            )
        )

    # Removed parameters (not accounted for by rename)
    for name in removed_names:
        if name in renamed_map:
            continue
        severity = Severity.WARNING if new_has_kwargs else Severity.BREAKING
        fix = (
            f"Remove `{name}` argument from calls to `{old_sym.qualname}`."
            if not new_has_kwargs
            else f"Parameter `{name}` was removed from explicit signature (now caught by `**kwargs`); verify it is still supported."
        )
        changes.append(
            ApiChange(
                package=package,
                symbol=old_sym.qualname,
                change_kind=ApiChangeKind.PARAM_REMOVED,
                severity=severity,
                description=f"Parameter '{name}' was removed from '{old_sym.qualname}'.",
                old_signature=old_sig,
                new_signature=new_sig,
                suggested_fix=fix,
                affected_param=name,
                old_version=old_version,
                new_version=new_version,
            )
        )

    # Newly added required parameters
    for name in added_names:
        if name in renamed_map.values():
            continue
        p = new_params[name]
        if not p.has_default:
            changes.append(
                ApiChange(
                    package=package,
                    symbol=old_sym.qualname,
                    change_kind=ApiChangeKind.PARAM_REQUIRED_ADDED,
                    severity=Severity.BREAKING,
                    description=f"New required parameter '{name}' was added to '{old_sym.qualname}' without a default value.",
                    old_signature=old_sig,
                    new_signature=new_sig,
                    suggested_fix=f"Pass `{name}=...` when calling `{old_sym.qualname}`.",
                    affected_param=name,
                    old_version=old_version,
                    new_version=new_version,
                )
            )

    # Existing parameter became required (default removed) or changed kind (e.g. positional -> keyword-only)
    for name, old_p in old_params.items():
        if name not in new_params:
            continue
        new_p = new_params[name]
        if old_p.has_default and not new_p.has_default and new_p.kind not in ("VAR_POSITIONAL", "VAR_KEYWORD"):
            changes.append(
                ApiChange(
                    package=package,
                    symbol=old_sym.qualname,
                    change_kind=ApiChangeKind.PARAM_REQUIRED_ADDED,
                    severity=Severity.BREAKING,
                    description=f"Parameter '{name}' in '{old_sym.qualname}' no longer has a default value and is now required.",
                    old_signature=old_sig,
                    new_signature=new_sig,
                    suggested_fix=f"Explicitly pass `{name}=...` when calling `{old_sym.qualname}`.",
                    affected_param=name,
                    old_version=old_version,
                    new_version=new_version,
                )
            )
        if old_p.kind == "POSITIONAL_OR_KEYWORD" and new_p.kind == "KEYWORD_ONLY":
            changes.append(
                ApiChange(
                    package=package,
                    symbol=old_sym.qualname,
                    change_kind=ApiChangeKind.SIGNATURE_CHANGED,
                    severity=Severity.BREAKING,
                    description=f"Parameter '{name}' in '{old_sym.qualname}' became keyword-only.",
                    old_signature=old_sig,
                    new_signature=new_sig,
                    suggested_fix=f"Pass `{name}=...` as a keyword argument instead of a positional argument.",
                    affected_param=name,
                    old_version=old_version,
                    new_version=new_version,
                )
            )
        elif old_p.kind == "POSITIONAL_OR_KEYWORD" and new_p.kind == "POSITIONAL_ONLY":
            changes.append(
                ApiChange(
                    package=package,
                    symbol=old_sym.qualname,
                    change_kind=ApiChangeKind.SIGNATURE_CHANGED,
                    severity=Severity.BREAKING,
                    description=f"Parameter '{name}' in '{old_sym.qualname}' became positional-only.",
                    old_signature=old_sig,
                    new_signature=new_sig,
                    suggested_fix=f"Pass `{name}` positionally instead of using `{name}=...`.",
                    affected_param=name,
                    old_version=old_version,
                    new_version=new_version,
                )
            )

    # Reordered positional parameters
    common_old_order = [p.name for p in old_pos if p.name in {np.name for np in new_pos}]
    common_new_order = [p.name for p in new_pos if p.name in {op.name for op in old_pos}]
    if common_old_order != common_new_order:
        changes.append(
            ApiChange(
                package=package,
                symbol=old_sym.qualname,
                change_kind=ApiChangeKind.PARAM_REORDERED,
                severity=Severity.BREAKING,
                description=(
                    f"Positional parameter order changed in '{old_sym.qualname}': "
                    f"({', '.join(common_old_order)}) -> ({', '.join(common_new_order)})."
                ),
                old_signature=old_sig,
                new_signature=new_sig,
                suggested_fix=f"Use keyword arguments or reorder positional arguments to match `({', '.join(p.name for p in new_pos)})`.",
                old_version=old_version,
                new_version=new_version,
            )
        )
    elif not new_has_varargs and len(old_pos) > len(new_pos) and not removed_names:
        # Unlikely, but guards positional shrink
        pass

    return changes


def diff_api_snapshots(
    old_snapshot: ApiSnapshot,
    new_snapshot: ApiSnapshot,
) -> list[ApiChange]:
    """Compare two ApiSnapshots and return all detected ApiChanges."""
    changes: list[ApiChange] = []
    package = new_snapshot.package or old_snapshot.package
    old_syms = old_snapshot.symbols
    new_syms = new_snapshot.symbols

    removed_keys = sorted(set(old_syms) - set(new_syms))
    added_keys = sorted(set(new_syms) - set(old_syms))

    # Group added symbols by parent namespace for rename heuristics
    added_by_ns: dict[str, dict[str, SymbolSpec]] = {}
    for k in added_keys:
        ns = _parent_namespace(k)
        added_by_ns.setdefault(ns, {})[k] = new_syms[k]

    # Identify removed parent namespaces (modules/classes) to avoid redundant child noise
    removed_parents: set[str] = set()
    for k in removed_keys:
        if old_syms[k].kind in ("module", "class"):
            removed_parents.add(k)

    for k in removed_keys:
        sym = old_syms[k]
        # Skip child methods/attributes if parent module or class was itself removed
        if any(k.startswith(f"{parent}.") for parent in removed_parents):
            continue

        ns = _parent_namespace(k)
        rename_target = _find_rename_candidate(k, sym, added_by_ns.get(ns, {}))
        if rename_target:
            short_new = _short_name(rename_target)
            changes.append(
                ApiChange(
                    package=package,
                    symbol=k,
                    change_kind=ApiChangeKind.RENAMED,
                    severity=Severity.BREAKING,
                    description=f"'{k}' ({sym.kind}) was removed; likely renamed to '{rename_target}'.",
                    old_signature=format_signature(sym),
                    new_signature=format_signature(new_syms[rename_target]),
                    suggested_fix=f"Replace `{_short_name(k)}` with `{short_new}` (`{rename_target}`).",
                    replacement=rename_target,
                    old_version=old_snapshot.version,
                    new_version=new_snapshot.version,
                )
            )
        else:
            changes.append(
                ApiChange(
                    package=package,
                    symbol=k,
                    change_kind=ApiChangeKind.REMOVED,
                    severity=Severity.BREAKING,
                    description=f"'{k}' ({sym.kind}) was removed in version {new_snapshot.version or 'new'}.",
                    old_signature=format_signature(sym),
                    suggested_fix=f"Remove or replace usage of `{k}`; consult {package} migration notes.",
                    old_version=old_snapshot.version,
                    new_version=new_snapshot.version,
                )
            )

    # Compare surviving symbols
    for k in sorted(set(old_syms) & set(new_syms)):
        old_sym = old_syms[k]
        new_sym = new_syms[k]

        if old_sym.kind in ("function", "method") and new_sym.kind in ("function", "method"):
            changes.extend(
                _compare_signatures(
                    package,
                    old_sym,
                    new_sym,
                    old_snapshot.version,
                    new_snapshot.version,
                )
            )
        elif old_sym.kind != new_sym.kind:
            changes.append(
                ApiChange(
                    package=package,
                    symbol=k,
                    change_kind=ApiChangeKind.BEHAVIOR_CHANGED,
                    severity=Severity.BREAKING,
                    description=f"Symbol '{k}' changed kind from {old_sym.kind} to {new_sym.kind}.",
                    suggested_fix=f"Review usages of `{k}` as it changed from {old_sym.kind} to {new_sym.kind}.",
                    old_version=old_snapshot.version,
                    new_version=new_snapshot.version,
                )
            )

        # Deprecation checks
        if new_sym.deprecated is not None:
            dep = new_sym.deprecated
            newly_deprecated = old_sym.deprecated is None
            prefix = "Newly deprecated" if newly_deprecated else "Deprecated API"
            rep_hint = f" Use `{dep.replacement}` instead." if dep.replacement else ""
            detail = f" ({dep.message})" if dep.message else ""
            changes.append(
                ApiChange(
                    package=package,
                    symbol=k,
                    change_kind=ApiChangeKind.DEPRECATED,
                    severity=Severity.WARNING,
                    description=f"{prefix}: '{k}' is marked deprecated{detail}.",
                    old_signature=format_signature(old_sym),
                    new_signature=format_signature(new_sym),
                    suggested_fix=f"Migrate away from deprecated `{k}`.{rep_hint}".strip(),
                    replacement=dep.replacement,
                    old_version=old_snapshot.version,
                    new_version=new_snapshot.version,
                )
            )

    return changes


def extract_deprecations_from_snapshot(snapshot: ApiSnapshot) -> list[ApiChange]:
    """Extract all symbols currently marked deprecated in a single ApiSnapshot."""
    changes: list[ApiChange] = []
    for k, sym in sorted(snapshot.symbols.items()):
        if sym.deprecated is not None:
            dep = sym.deprecated
            rep_hint = f" Use `{dep.replacement}` instead." if dep.replacement else ""
            detail = f" ({dep.message})" if dep.message else ""
            changes.append(
                ApiChange(
                    package=snapshot.package,
                    symbol=k,
                    change_kind=ApiChangeKind.DEPRECATED,
                    severity=Severity.WARNING,
                    description=f"Deprecated API in {snapshot.package} {snapshot.version}: '{k}'{detail}.",
                    new_signature=format_signature(sym),
                    suggested_fix=f"Migrate away from deprecated `{k}`.{rep_hint}".strip(),
                    replacement=dep.replacement,
                    new_version=snapshot.version,
                )
            )
    return changes
