"""Extract public API signatures and deprecation metadata from packages."""

from __future__ import annotations

import ast
import importlib
import importlib.metadata as importlib_metadata
import importlib.util
import inspect
import json
import re
from pathlib import Path

from .manifest import STATE_DIR_NAME, normalize_package_name, resolve_import_names
from .models import ApiSnapshot, DeprecationInfo, ParameterSpec, SymbolSpec

SNAPSHOTS_DIR_NAME = "snapshots"

_DEPRECATION_WARNINGS = {
    "DeprecationWarning",
    "PendingDeprecationWarning",
    "FutureWarning",
}

_REPLACEMENT_RE = re.compile(
    r"(?:use|replaced by|prefer|migrate to|switch to)\s+[`'\"]?([A-Za-z_][A-Za-z0-9_.]*(?:\(\))?)[`'\"]?",
    re.IGNORECASE,
)
_DOC_DEPRECATED_RE = re.compile(
    r"(?:\.\.\s*deprecated::\s*([^\n]*)|^\s*Deprecated(?:\s+since\s+([^\n:]+))?:\s*(.*))",
    re.IGNORECASE | re.MULTILINE,
)


def _extract_replacement_hint(text: str) -> str | None:
    if not text:
        return None
    match = _REPLACEMENT_RE.search(text)
    if match:
        return match.group(1)
    return None


def _const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _unparse_safe(node: ast.AST | None) -> str | None:
    if node is None:
        return None
    try:
        return ast.unparse(node)
    except Exception:
        return None


def _iter_shallow_nodes(stmts: list[ast.stmt]) -> list[ast.AST]:
    """Yield AST nodes inside `stmts` without descending into nested defs/classes."""
    nodes: list[ast.AST] = []
    stack: list[ast.AST] = list(stmts)
    while stack:
        cur = stack.pop()
        nodes.append(cur)
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        stack.extend(ast.iter_child_nodes(cur))
    return nodes


def _detect_deprecation(
    decorators: list[ast.expr],
    body: list[ast.stmt],
    docstring: str,
) -> DeprecationInfo | None:
    # 1. Decorator check: @deprecated("..."), @warnings.deprecated("...")
    for dec in decorators:
        dec_name = ""
        msg = ""
        if isinstance(dec, ast.Name):
            dec_name = dec.id
        elif isinstance(dec, ast.Attribute):
            dec_name = dec.attr
        elif isinstance(dec, ast.Call):
            if isinstance(dec.func, ast.Name):
                dec_name = dec.func.id
            elif isinstance(dec.func, ast.Attribute):
                dec_name = dec.func.attr
            if dec.args:
                msg = _const_str(dec.args[0]) or ""
            for kw in dec.keywords:
                if kw.arg in ("reason", "message", "details") and not msg:
                    msg = _const_str(kw.value) or ""
        if "deprecated" in dec_name.lower():
            return DeprecationInfo(
                message=msg or f"Marked with @{dec_name}",
                replacement=_extract_replacement_hint(msg),
            )

    # 2. Body check: warnings.warn(..., DeprecationWarning) in this scope only
    for sub in _iter_shallow_nodes(body):
        if isinstance(sub, ast.Call):
            func_name = ""
            if isinstance(sub.func, ast.Attribute):
                func_name = sub.func.attr
            elif isinstance(sub.func, ast.Name):
                func_name = sub.func.id
            if func_name == "warn" and sub.args:
                msg = _const_str(sub.args[0]) or ""
                is_dep_cat = False
                if len(sub.args) >= 2:
                    cat = _unparse_safe(sub.args[1]) or ""
                    if any(w in cat for w in _DEPRECATION_WARNINGS):
                        is_dep_cat = True
                for kw in sub.keywords:
                    if kw.arg == "category":
                        cat = _unparse_safe(kw.value) or ""
                        if any(w in cat for w in _DEPRECATION_WARNINGS):
                            is_dep_cat = True
                if is_dep_cat or "deprecat" in msg.lower():
                    return DeprecationInfo(
                        message=msg or "Emits deprecation warning",
                        replacement=_extract_replacement_hint(msg),
                    )

    # 3. Docstring check
    if docstring:
        doc_match = _DOC_DEPRECATED_RE.search(docstring)
        if doc_match:
            since = (doc_match.group(1) or doc_match.group(2) or "").strip() or None
            msg = (doc_match.group(3) or doc_match.group(0)).strip()
            return DeprecationInfo(
                message=msg,
                since=since,
                replacement=_extract_replacement_hint(docstring),
            )

    return None


def _extract_parameters(args: ast.arguments, drop_first: bool = False) -> list[ParameterSpec]:
    params: list[ParameterSpec] = []

    pos_only = list(args.posonlyargs)
    regular = list(args.args)
    all_pos = pos_only + regular

    # Align defaults with positional args
    defaults = [None] * (len(all_pos) - len(args.defaults)) + list(args.defaults)

    idx_start = 1 if drop_first and all_pos and all_pos[0].arg in ("self", "cls") else 0

    for i in range(idx_start, len(all_pos)):
        arg = all_pos[i]
        default_node = defaults[i]
        kind = "POSITIONAL_ONLY" if i < len(pos_only) else "POSITIONAL_OR_KEYWORD"
        params.append(
            ParameterSpec(
                name=arg.arg,
                kind=kind,
                has_default=default_node is not None,
                default_repr=_unparse_safe(default_node),
                annotation=_unparse_safe(arg.annotation),
            )
        )

    if args.vararg:
        params.append(
            ParameterSpec(
                name=args.vararg.arg,
                kind="VAR_POSITIONAL",
                has_default=False,
                annotation=_unparse_safe(args.vararg.annotation),
            )
        )

    for kw_arg, kw_default in zip(args.kwonlyargs, args.kw_defaults):
        params.append(
            ParameterSpec(
                name=kw_arg.arg,
                kind="KEYWORD_ONLY",
                has_default=kw_default is not None,
                default_repr=_unparse_safe(kw_default),
                annotation=_unparse_safe(kw_arg.annotation),
            )
        )

    if args.kwarg:
        params.append(
            ParameterSpec(
                name=args.kwarg.arg,
                kind="VAR_KEYWORD",
                has_default=False,
                annotation=_unparse_safe(args.kwarg.annotation),
            )
        )

    return params


def _resolve_relative_module(current_module: str, level: int, target: str | None, is_pkg_init: bool) -> str:
    parts = current_module.split(".")
    if not is_pkg_init:
        parts = parts[:-1]
    if level > 1:
        parts = parts[: max(0, len(parts) - (level - 1))]
    if target:
        return ".".join(parts + [target]) if parts else target
    return ".".join(parts)


def extract_api_from_source(
    source_path: str | Path,
    package_name: str,
    version: str = "",
) -> ApiSnapshot:
    """Extract public API symbols from a package source directory or single module file."""
    root = Path(source_path).resolve()
    snapshot = ApiSnapshot(package=package_name, version=version)

    py_files: list[tuple[str, Path, bool]] = []  # (module_name, file_path, is_init)
    if root.is_file():
        py_files.append((package_name, root, False))
    elif root.is_dir():
        # Support either passing the package dir itself (e.g. path/to/mypkg)
        # or a parent src dir containing mypkg/
        pkg_candidates = [root]
        import_names = resolve_import_names(package_name)
        for imp in import_names:
            sub = root / imp.replace(".", "/")
            if sub.is_dir() and (sub / "__init__.py").is_file():
                pkg_candidates = [sub]
                break
            src_sub = root / "src" / imp.replace(".", "/")
            if src_sub.is_dir() and (src_sub / "__init__.py").is_file():
                pkg_candidates = [src_sub]
                break

        base_dir = pkg_candidates[0]
        base_mod = base_dir.name
        for py in sorted(base_dir.rglob("*.py")):
            rel = py.relative_to(base_dir)
            if any(part.startswith("_") and part != "__init__.py" for part in rel.parts):
                # Skip private internal submodules unless __init__.py
                if rel.name != "__init__.py":
                    continue
            if rel.name == "__init__.py":
                mod_parts = [base_mod] + list(rel.parts[:-1])
                py_files.append((".".join(mod_parts), py, True))
            else:
                mod_parts = [base_mod] + list(rel.parts[:-1]) + [rel.stem]
                py_files.append((".".join(mod_parts), py, False))

    reexports: list[tuple[str, str, str]] = []  # (init_module, exported_name, source_qualname)

    for mod_name, py_file, is_init in py_files:
        try:
            text = py_file.read_text(encoding="utf-8")
            tree = ast.parse(text, filename=str(py_file))
        except (OSError, UnicodeDecodeError, SyntaxError):
            continue

        rel_file = py_file.name if root.is_file() else py_file.relative_to(root).as_posix()
        mod_doc = ast.get_docstring(tree) or ""
        mod_dep = _detect_deprecation([], tree.body, mod_doc)
        snapshot.symbols[mod_name] = SymbolSpec(
            qualname=mod_name,
            kind="module",
            docstring=mod_doc,
            deprecated=mod_dep,
            source_file=rel_file,
            line=1,
        )

        # Parse __all__ if present
        explicit_all: set[str] | None = None
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name) and t.id == "__all__":
                        if isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
                            items = [_const_str(el) for el in node.value.elts]
                            explicit_all = {i for i in items if i}

        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name.startswith("_") and (explicit_all is None or node.name not in explicit_all):
                    continue
                doc = ast.get_docstring(node) or ""
                dep = _detect_deprecation(node.decorator_list, node.body, doc)
                qual = f"{mod_name}.{node.name}"
                snapshot.symbols[qual] = SymbolSpec(
                    qualname=qual,
                    kind="function",
                    parameters=_extract_parameters(node.args, drop_first=False),
                    return_annotation=_unparse_safe(node.returns),
                    docstring=doc,
                    deprecated=dep,
                    source_file=rel_file,
                    line=node.lineno,
                )

            elif isinstance(node, ast.ClassDef):
                if node.name.startswith("_") and (explicit_all is None or node.name not in explicit_all):
                    continue
                cls_doc = ast.get_docstring(node) or ""
                cls_dep = _detect_deprecation(node.decorator_list, node.body, cls_doc)
                cls_qual = f"{mod_name}.{node.name}"
                bases = [_unparse_safe(b) or "" for b in node.bases]
                snapshot.symbols[cls_qual] = SymbolSpec(
                    qualname=cls_qual,
                    kind="class",
                    bases=[b for b in bases if b],
                    docstring=cls_doc,
                    deprecated=cls_dep,
                    source_file=rel_file,
                    line=node.lineno,
                )

                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        if item.name.startswith("_") and item.name != "__init__":
                            continue
                        is_staticmethod = any(
                            (_unparse_safe(d) or "").endswith("staticmethod")
                            for d in item.decorator_list
                        )
                        m_doc = ast.get_docstring(item) or ""
                        m_dep = _detect_deprecation(item.decorator_list, item.body, m_doc)
                        m_qual = f"{cls_qual}.{item.name}"
                        snapshot.symbols[m_qual] = SymbolSpec(
                            qualname=m_qual,
                            kind="method",
                            parameters=_extract_parameters(
                                item.args, drop_first=not is_staticmethod
                            ),
                            return_annotation=_unparse_safe(item.returns),
                            docstring=m_doc,
                            deprecated=m_dep,
                            source_file=rel_file,
                            line=item.lineno,
                        )

            elif isinstance(node, ast.Assign):
                # Skip typing helper variables (e.g. T = TypeVar("T"), P = ParamSpec("P"))
                rhs_unparsed = _unparse_safe(node.value) or ""
                if any(
                    tok in rhs_unparsed
                    for tok in ("TypeVar(", "ParamSpec(", "TypeVarTuple(", "NewType(")
                ):
                    continue
                for t in node.targets:
                    if isinstance(t, ast.Name) and t.id != "__all__":
                        if t.id.startswith("_") and (explicit_all is None or t.id not in explicit_all):
                            continue
                        qual = f"{mod_name}.{t.id}"
                        snapshot.symbols.setdefault(
                            qual,
                            SymbolSpec(
                                qualname=qual,
                                kind="attribute",
                                source_file=rel_file,
                                line=node.lineno,
                            ),
                        )

            elif isinstance(node, ast.ImportFrom) and is_init:
                src_mod = (
                    _resolve_relative_module(mod_name, node.level, node.module, True)
                    if node.level > 0
                    else (node.module or "")
                )
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    exported_name = alias.asname or alias.name
                    if explicit_all is None or exported_name in explicit_all:
                        reexports.append((mod_name, exported_name, f"{src_mod}.{alias.name}"))

    # Propagate re-exported symbols (including class methods!) to package __init__ namespace
    for init_mod, exported_name, src_qual in reexports:
        target_qual = f"{init_mod}.{exported_name}"
        if src_qual in snapshot.symbols and target_qual not in snapshot.symbols:
            orig = snapshot.symbols[src_qual]
            snapshot.symbols[target_qual] = SymbolSpec(
                qualname=target_qual,
                kind=orig.kind,
                parameters=list(orig.parameters),
                return_annotation=orig.return_annotation,
                bases=list(orig.bases),
                docstring=orig.docstring,
                deprecated=orig.deprecated,
                source_file=orig.source_file,
                line=orig.line,
            )
            # Also copy methods if it's a class
            if orig.kind == "class":
                prefix = f"{src_qual}."
                for sym_name, sym_spec in list(snapshot.symbols.items()):
                    if sym_name.startswith(prefix):
                        suffix = sym_name[len(prefix):]
                        new_m_qual = f"{target_qual}.{suffix}"
                        snapshot.symbols.setdefault(
                            new_m_qual,
                            SymbolSpec(
                                qualname=new_m_qual,
                                kind=sym_spec.kind,
                                parameters=list(sym_spec.parameters),
                                return_annotation=sym_spec.return_annotation,
                                bases=list(sym_spec.bases),
                                docstring=sym_spec.docstring,
                                deprecated=sym_spec.deprecated,
                                source_file=sym_spec.source_file,
                                line=sym_spec.line,
                            ),
                        )

    return snapshot


def extract_api_from_installed(package_name: str) -> ApiSnapshot | None:
    """Extract API snapshot for an installed package in the current Python environment."""
    version = ""
    try:
        dist = importlib_metadata.distribution(package_name)
        version = dist.version
    except importlib_metadata.PackageNotFoundError:
        pass

    for import_name in resolve_import_names(package_name):
        try:
            spec = importlib.util.find_spec(import_name)
        except (ImportError, ValueError, ModuleNotFoundError):
            continue
        if spec is None:
            continue

        if spec.submodule_search_locations:
            loc = Path(list(spec.submodule_search_locations)[0])
            if loc.is_dir():
                return extract_api_from_source(loc, package_name=package_name, version=version)
        elif spec.origin and spec.origin.endswith(".py"):
            return extract_api_from_source(Path(spec.origin), package_name=package_name, version=version)

        # Fallback: runtime inspect for compiled/extension modules
        try:
            mod = importlib.import_module(import_name)
            return _extract_runtime_module(mod, package_name, version)
        except Exception:
            continue

    return None


def _extract_runtime_module(mod: object, package_name: str, version: str) -> ApiSnapshot:
    mod_name = getattr(mod, "__name__", package_name)
    snapshot = ApiSnapshot(package=package_name, version=version)
    exported = getattr(mod, "__all__", None)
    names = exported if isinstance(exported, (list, tuple)) else dir(mod)

    for name in names:
        if name.startswith("_"):
            continue
        try:
            obj = getattr(mod, name)
        except Exception:
            continue
        qual = f"{mod_name}.{name}"
        if inspect.isfunction(obj) or inspect.isbuiltin(obj):
            params = _inspect_signature_params(obj)
            doc = inspect.getdoc(obj) or ""
            snapshot.symbols[qual] = SymbolSpec(
                qualname=qual,
                kind="function",
                parameters=params,
                docstring=doc,
                deprecated=_detect_deprecation([], [], doc),
            )
        elif inspect.isclass(obj):
            doc = inspect.getdoc(obj) or ""
            snapshot.symbols[qual] = SymbolSpec(
                qualname=qual,
                kind="class",
                docstring=doc,
                deprecated=_detect_deprecation([], [], doc),
            )
            for m_name, m_obj in inspect.getmembers(obj, predicate=inspect.isroutine):
                if m_name.startswith("_") and m_name != "__init__":
                    continue
                m_doc = inspect.getdoc(m_obj) or ""
                snapshot.symbols[f"{qual}.{m_name}"] = SymbolSpec(
                    qualname=f"{qual}.{m_name}",
                    kind="method",
                    parameters=_inspect_signature_params(m_obj, drop_self=True),
                    docstring=m_doc,
                    deprecated=_detect_deprecation([], [], m_doc),
                )
    return snapshot


def _inspect_signature_params(obj: object, drop_self: bool = False) -> list[ParameterSpec]:
    params: list[ParameterSpec] = []
    try:
        sig = inspect.signature(obj)  # type: ignore[arg-type]
    except (ValueError, TypeError):
        return params
    for i, (name, p) in enumerate(sig.parameters.items()):
        if drop_self and i == 0 and name in ("self", "cls"):
            continue
        has_def = p.default is not inspect.Parameter.empty
        params.append(
            ParameterSpec(
                name=name,
                kind=p.kind.name,
                has_default=has_def,
                default_repr=repr(p.default) if has_def else None,
            )
        )
    return params


def save_api_snapshot(project_root: Path, snapshot: ApiSnapshot) -> Path:
    """Save an ApiSnapshot to .dependency_impact/snapshots/<pkg>.json."""
    snap_dir = project_root / STATE_DIR_NAME / SNAPSHOTS_DIR_NAME
    snap_dir.mkdir(parents=True, exist_ok=True)
    norm = normalize_package_name(snapshot.package)
    out_path = snap_dir / f"{norm}.json"
    out_path.write_text(json.dumps(snapshot.to_dict(), indent=2), encoding="utf-8")
    return out_path


def load_api_snapshot(project_root: Path, package_name: str) -> ApiSnapshot | None:
    """Load a previously saved ApiSnapshot from .dependency_impact/snapshots/."""
    norm = normalize_package_name(package_name)
    snap_path = project_root / STATE_DIR_NAME / SNAPSHOTS_DIR_NAME / f"{norm}.json"
    if not snap_path.is_file():
        return None
    try:
        data = json.loads(snap_path.read_text(encoding="utf-8"))
        return ApiSnapshot.from_dict(data)
    except (OSError, json.JSONDecodeError, KeyError):
        return None
