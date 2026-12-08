"""AST-based project scanner for dependency usages and internal call graphs."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path

from .manifest import normalize_package_name, resolve_import_names
from .models import ProjectUsage, UsageKind

DEFAULT_IGNORE_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    ".env",
    "env",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "build",
    "dist",
    ".tox",
    ".nox",
    ".dependency_impact",
}


@dataclass
class ScanResult:
    """Result of scanning a project directory."""

    files_scanned: int = 0
    usages: list[ProjectUsage] = field(default_factory=list)
    # reverse_call_graph[callee_qualname] = set of caller_qualname
    reverse_call_graph: dict[str, set[str]] = field(default_factory=dict)
    defined_functions: set[str] = field(default_factory=set)
    errors: list[str] = field(default_factory=list)


def _extract_attr_chain(node: ast.AST) -> list[str] | None:
    """Convert `a.b.c` AST expression into `['a', 'b', 'c']`, or None if dynamic."""
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, ast.Attribute):
        base = _extract_attr_chain(node.value)
        if base is not None:
            return base + [node.attr]
    return None


def _get_source_line(lines: list[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()
    return ""


class _FileVisitor(ast.NodeVisitor):
    """Visits a single Python AST to extract external usages and internal calls."""

    def __init__(
        self,
        file_path: str,
        lines: list[str],
        import_to_package: dict[str, str],
    ) -> None:
        self.file_path = file_path
        self.lines = lines
        self.import_to_package = import_to_package
        self.usages: list[ProjectUsage] = []
        self.internal_calls: list[tuple[str, str]] = []  # (caller, callee)
        self.defined_functions: set[str] = set()

        # Scope stacks
        self._class_stack: list[str] = []
        self._func_stack: list[str] = []
        # alias_map: local_name -> (canonical_package, resolved_symbol_prefix)
        self._alias_scopes: list[dict[str, tuple[str, str]]] = [{}]
        # type_map: var_name -> (canonical_package, resolved_class_symbol)
        self._type_scopes: list[dict[str, tuple[str, str]]] = [{}]
        # Track Call func nodes already emitted so visit_Attribute doesn't duplicate them
        self._handled_call_func_ids: set[int] = set()

    @property
    def _enclosing_class(self) -> str | None:
        return ".".join(self._class_stack) if self._class_stack else None

    @property
    def _enclosing_function(self) -> str:
        return ".".join(self._func_stack) if self._func_stack else "<module>"

    @property
    def _qualified_enclosing(self) -> str:
        if self._class_stack and self._func_stack:
            return f"{'.'.join(self._class_stack)}.{'.'.join(self._func_stack)}"
        if self._func_stack:
            return ".".join(self._func_stack)
        if self._class_stack:
            return ".".join(self._class_stack)
        return "<module>"

    def _lookup_alias(self, name: str) -> tuple[str, str] | None:
        for scope in reversed(self._alias_scopes):
            if name in scope:
                return scope[name]
        return None

    def _lookup_type(self, name: str) -> tuple[str, str] | None:
        for scope in reversed(self._type_scopes):
            if name in scope:
                return scope[name]
        return None

    def _match_package(self, module_name: str) -> str | None:
        if not module_name:
            return None
        # Match longest prefix first (e.g. google.cloud.storage vs google)
        parts = module_name.split(".")
        for i in range(len(parts), 0, -1):
            prefix = ".".join(parts[:i])
            if prefix in self.import_to_package:
                return self.import_to_package[prefix]
        return None

    def _resolve_chain(self, chain: list[str]) -> tuple[str, str] | None:
        if not chain:
            return None
        root = chain[0]
        # 1. Direct or imported alias match
        alias_hit = self._lookup_alias(root)
        if alias_hit:
            pkg, prefix = alias_hit
            if len(chain) == 1:
                return pkg, prefix
            return pkg, f"{prefix}.{'.'.join(chain[1:])}"

        # 2. Local variable typed or instantiated from dependency class
        type_hit = self._lookup_type(root)
        if type_hit and len(chain) > 1:
            pkg, cls_sym = type_hit
            return pkg, f"{cls_sym}.{'.'.join(chain[1:])}"

        return None

    def _add_usage(
        self,
        node: ast.AST,
        package: str,
        symbol: str,
        kind: UsageKind,
        positional_arg_count: int = 0,
        keyword_args: list[str] | None = None,
        has_star_args: bool = False,
        has_double_star_kwargs: bool = False,
    ) -> None:
        lineno = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0)
        self.usages.append(
            ProjectUsage(
                file_path=self.file_path,
                line=lineno,
                col=col,
                package=package,
                symbol=symbol,
                usage_kind=kind,
                enclosing_function=self._enclosing_function,
                enclosing_class=self._enclosing_class,
                positional_arg_count=positional_arg_count,
                keyword_args=keyword_args or [],
                has_star_args=has_star_args,
                has_double_star_kwargs=has_double_star_kwargs,
                snippet=_get_source_line(self.lines, lineno),
            )
        )

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            pkg = self._match_package(alias.name)
            if pkg:
                local_name = alias.asname or alias.name.split(".")[0]
                if alias.asname:
                    self._alias_scopes[-1][local_name] = (pkg, alias.name)
                else:
                    self._alias_scopes[-1][local_name] = (pkg, alias.name.split(".")[0])
                self._add_usage(node, pkg, alias.name, UsageKind.IMPORT)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level and node.level > 0:
            # Relative import within the project
            return
        mod = node.module or ""
        pkg = self._match_package(mod)
        if pkg:
            for alias in node.names:
                if alias.name == "*":
                    self._add_usage(node, pkg, f"{mod}.*", UsageKind.FROM_IMPORT)
                    continue
                full_sym = f"{mod}.{alias.name}" if mod else alias.name
                local_name = alias.asname or alias.name
                self._alias_scopes[-1][local_name] = (pkg, full_sym)
                self._add_usage(node, pkg, full_sym, UsageKind.FROM_IMPORT)
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for base in node.bases:
            chain = _extract_attr_chain(base)
            if chain:
                resolved = self._resolve_chain(chain)
                if resolved:
                    pkg, sym = resolved
                    self._add_usage(base, pkg, sym, UsageKind.INHERITANCE)

        self._class_stack.append(node.name)
        self._alias_scopes.append({})
        self._type_scopes.append({})
        self.generic_visit(node)
        self._type_scopes.pop()
        self._alias_scopes.pop()
        self._class_stack.pop()

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self._func_stack.append(node.name)
        self.defined_functions.add(self._qualified_enclosing)
        self._alias_scopes.append({})
        self._type_scopes.append({})

        # Record parameter type annotations if they reference a dependency class
        all_args = (
            list(node.args.posonlyargs)
            + list(node.args.args)
            + list(node.args.kwonlyargs)
        )
        for arg in all_args:
            if arg.annotation:
                chain = _extract_attr_chain(arg.annotation)
                if chain:
                    resolved = self._resolve_chain(chain)
                    if resolved:
                        self._type_scopes[-1][arg.arg] = resolved

        for stmt in node.body:
            self.visit(stmt)

        self._type_scopes.pop()
        self._alias_scopes.pop()
        self._func_stack.pop()

        # Also visit decorators & defaults in outer scope
        for dec in node.decorator_list:
            self.visit(dec)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        # Track simple `x = pkg.Client(...)` or `x = pkg.Client`
        rhs_resolved: tuple[str, str] | None = None
        if isinstance(node.value, ast.Call):
            chain = _extract_attr_chain(node.value.func)
            if chain:
                rhs_resolved = self._resolve_chain(chain)
        else:
            chain = _extract_attr_chain(node.value)
            if chain:
                rhs_resolved = self._resolve_chain(chain)

        if rhs_resolved:
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self._type_scopes[-1][target.id] = rhs_resolved
                self.visit(target)
        else:
            for target in node.targets:
                self.visit(target)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value:
            self.visit(node.value)
        chain = _extract_attr_chain(node.annotation)
        if chain and isinstance(node.target, ast.Name):
            resolved = self._resolve_chain(chain)
            if resolved:
                self._type_scopes[-1][node.target.id] = resolved
        self.visit(node.target)

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars and isinstance(item.optional_vars, ast.Name):
                if isinstance(item.context_expr, ast.Call):
                    chain = _extract_attr_chain(item.context_expr.func)
                    if chain:
                        resolved = self._resolve_chain(chain)
                        if resolved:
                            self._type_scopes[-1][item.optional_vars.id] = resolved
                self.visit(item.optional_vars)
        for stmt in node.body:
            self.visit(stmt)

    def visit_Call(self, node: ast.Call) -> None:
        chain = _extract_attr_chain(node.func)
        if chain:
            resolved = self._resolve_chain(chain)
            if resolved:
                pkg, sym = resolved
                self._handled_call_func_ids.add(id(node.func))
                pos_count = sum(1 for a in node.args if not isinstance(a, ast.Starred))
                has_star = any(isinstance(a, ast.Starred) for a in node.args)
                kw_names = [kw.arg for kw in node.keywords if kw.arg is not None]
                has_dstar = any(kw.arg is None for kw in node.keywords)
                self._add_usage(
                    node,
                    pkg,
                    sym,
                    UsageKind.CALL,
                    positional_arg_count=pos_count,
                    keyword_args=kw_names,
                    has_star_args=has_star,
                    has_double_star_kwargs=has_dstar,
                )
            else:
                # Track internal project call graph
                caller = self._qualified_enclosing
                callee = chain[-1] if chain[0] in ("self", "cls") and len(chain) > 1 else ".".join(chain)
                if len(chain) == 2 and chain[0] in ("self", "cls") and self._class_stack:
                    callee = f"{'.'.join(self._class_stack)}.{chain[1]}"
                self.internal_calls.append((caller, callee))

        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if id(node) not in self._handled_call_func_ids:
            chain = _extract_attr_chain(node)
            if chain:
                resolved = self._resolve_chain(chain)
                if resolved:
                    pkg, sym = resolved
                    self._add_usage(node, pkg, sym, UsageKind.ATTRIBUTE)
                    return  # Do not emit partial prefixes for the same attribute chain
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if id(node) not in self._handled_call_func_ids and isinstance(node.ctx, ast.Load):
            alias_hit = self._lookup_alias(node.id)
            if alias_hit:
                pkg, sym = alias_hit
                # Avoid spamming when the Name is just the base of an Attribute already handled
                # (visit_Attribute skips generic_visit when resolved, so this catches standalone references like `func_ref = old_func`)
                self._add_usage(node, pkg, sym, UsageKind.ATTRIBUTE)


def build_import_map(target_packages: list[str] | None = None) -> dict[str, str]:
    """Map Python import top-level/dotted names back to canonical package names."""
    mapping: dict[str, str] = {}
    if not target_packages:
        return mapping
    for pkg in target_packages:
        norm = normalize_package_name(pkg)
        for mod_name in resolve_import_names(pkg):
            mapping[mod_name] = pkg
            # Also map normalized name with underscores
            mapping.setdefault(norm.replace("-", "_"), pkg)
    return mapping


def _collect_python_files(
    project_root: Path, ignore_dirs: set[str] | None = None
) -> list[Path]:
    ignored = DEFAULT_IGNORE_DIRS if ignore_dirs is None else ignore_dirs
    files: list[Path] = []
    for path in sorted(project_root.rglob("*.py")):
        if any(part in ignored for part in path.relative_to(project_root).parts[:-1]):
            continue
        files.append(path)
    return files


def scan_project(
    project_root: str | Path,
    target_packages: list[str] | None = None,
    ignore_dirs: set[str] | None = None,
) -> ScanResult:
    """Scan all Python files in `project_root` for dependency usages and call graph."""
    root = Path(project_root).resolve()
    result = ScanResult()
    import_map = build_import_map(target_packages)

    # If no target packages specified, track any top-level non-stdlib/non-local import?
    # Better: when target_packages is None, caller can pass discovered manifest packages;
    # if still empty, we track all non-relative imports by top-level module name.
    track_all = target_packages is None

    py_files = _collect_python_files(root, ignore_dirs=ignore_dirs)
    local_modules = {p.stem for p in py_files}

    for py_file in py_files:
        try:
            source = py_file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            result.errors.append(f"{py_file}: {exc}")
            continue

        try:
            tree = ast.parse(source, filename=str(py_file))
        except SyntaxError as exc:
            result.errors.append(f"{py_file}:{exc.lineno}: SyntaxError: {exc.msg}")
            continue

        result.files_scanned += 1
        rel_path = py_file.relative_to(root).as_posix()
        lines = source.splitlines()

        effective_map = dict(import_map)
        if track_all:
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top not in local_modules:
                            effective_map.setdefault(top, top)
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    if top not in local_modules:
                        effective_map.setdefault(top, top)

        visitor = _FileVisitor(rel_path, lines, effective_map)
        visitor.visit(tree)
        result.usages.extend(visitor.usages)
        result.defined_functions.update(visitor.defined_functions)

        for caller, callee in visitor.internal_calls:
            if caller != "<module>":
                result.reverse_call_graph.setdefault(callee, set()).add(caller)

    return result


def get_transitive_callers(
    function_name: str,
    reverse_call_graph: dict[str, set[str]],
    max_depth: int = 5,
) -> list[str]:
    """Find transitive callers of `function_name` within the scanned project."""
    visited: set[str] = set()
    ordered: list[str] = []
    frontier = [function_name]
    depth = 0

    while frontier and depth < max_depth:
        next_frontier: list[str] = []
        for fn in frontier:
            # Match exact name or unqualified suffix if unique
            direct = set(reverse_call_graph.get(fn, set()))
            if "." in fn:
                short = fn.rsplit(".", 1)[1]
                direct |= reverse_call_graph.get(short, set())
            for caller in sorted(direct):
                if caller not in visited and caller != function_name:
                    visited.add(caller)
                    ordered.append(caller)
                    next_frontier.append(caller)
        frontier = next_frontier
        depth += 1

    return ordered
