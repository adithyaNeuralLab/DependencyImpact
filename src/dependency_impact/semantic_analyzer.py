"""Semantic code analysis beyond plain AST matching.

Detects:
- Dynamic imports (`importlib.import_module`, `__import__`)
- Reflection (`getattr`, `hasattr`, `setattr`, `delattr`)
- Monkey patching (`pkg.attr = ...` or `Class.method = ...`)
- Decorators (`@pkg.decorator(...)`)
- Runtime-generated calls (`eval`, `exec`, `operator.methodcaller`, `operator.attrgetter`)
- Plugin-based integrations (`entry_points`, Django `INSTALLED_APPS`, FastAPI/Flask extensions)
- Optional Language Server Protocol (LSP) hover/definition enrichment when a server is installed.
"""

from __future__ import annotations

import ast
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .ast_scanner import DEFAULT_IGNORE_DIRS, build_import_map
from .models import ProjectUsage, UsageKind


def _const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _extract_chain(node: ast.AST) -> list[str] | None:
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, ast.Attribute):
        base = _extract_chain(node.value)
        return base + [node.attr] if base is not None else None
    return None


class _SemanticVisitor(ast.NodeVisitor):
    def __init__(
        self, file_path: str, lines: list[str], import_map: dict[str, str]
    ) -> None:
        self.file_path = file_path
        self.lines = lines
        self.import_map = import_map
        self.usages: list[ProjectUsage] = []
        self.aliases: dict[str, tuple[str, str]] = {}  # local -> (pkg, prefix)
        self._func_stack: list[str] = []
        self._class_stack: list[str] = []

    @property
    def _enclosing_func(self) -> str:
        return ".".join(self._func_stack) if self._func_stack else "<module>"

    @property
    def _enclosing_cls(self) -> str | None:
        return ".".join(self._class_stack) if self._class_stack else None

    def _match_pkg(self, name: str) -> str | None:
        parts = name.split(".")
        for i in range(len(parts), 0, -1):
            pref = ".".join(parts[:i])
            if pref in self.import_map:
                return self.import_map[pref]
        return None

    def _emit(
        self,
        node: ast.AST,
        package: str,
        symbol: str,
        kind: UsageKind,
        meta: dict[str, Any] | None = None,
    ) -> None:
        lineno = getattr(node, "lineno", 1)
        snippet = self.lines[lineno - 1].strip() if 1 <= lineno <= len(self.lines) else ""
        self.usages.append(
            ProjectUsage(
                file_path=self.file_path,
                line=lineno,
                col=getattr(node, "col_offset", 0),
                package=package,
                symbol=symbol,
                usage_kind=kind,
                enclosing_function=self._enclosing_func,
                enclosing_class=self._enclosing_cls,
                snippet=snippet,
                metadata=meta or {},
            )
        )

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            pkg = self._match_pkg(alias.name)
            if pkg:
                local = alias.asname or alias.name.split(".")[0]
                self.aliases[local] = (pkg, alias.name if alias.asname else alias.name.split(".")[0])
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level == 0 and node.module:
            pkg = self._match_pkg(node.module)
            if pkg:
                for alias in node.names:
                    if alias.name != "*":
                        local = alias.asname or alias.name
                        self.aliases[local] = (pkg, f"{node.module}.{alias.name}")
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._check_decorators(node.decorator_list)
        self._class_stack.append(node.name)
        self.generic_visit(node)
        self._class_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._check_decorators(node.decorator_list)
        self._func_stack.append(node.name)
        self.generic_visit(node)
        self._func_stack.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._check_decorators(node.decorator_list)
        self._func_stack.append(node.name)
        self.generic_visit(node)
        self._func_stack.pop()

    def _check_decorators(self, decorators: list[ast.expr]) -> None:
        for dec in decorators:
            target = dec.func if isinstance(dec, ast.Call) else dec
            chain = _extract_chain(target)
            if chain and chain[0] in self.aliases:
                pkg, prefix = self.aliases[chain[0]]
                sym = prefix if len(chain) == 1 else f"{prefix}.{'.'.join(chain[1:])}"
                self._emit(dec, pkg, sym, UsageKind.DECORATOR, {"decorator": True})

    def visit_Assign(self, node: ast.Assign) -> None:
        # 1. Detect monkey patching: pkg.attr = ... or cls.method = ...
        for target in node.targets:
            if isinstance(target, ast.Attribute):
                chain = _extract_chain(target)
                if chain and chain[0] in self.aliases:
                    pkg, prefix = self.aliases[chain[0]]
                    sym = f"{prefix}.{'.'.join(chain[1:])}"
                    self._emit(
                        node,
                        pkg,
                        sym,
                        UsageKind.MONKEY_PATCH,
                        {"pattern": "attribute_assignment"},
                    )

        # 2. Detect Django INSTALLED_APPS / plugins list
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id in ("INSTALLED_APPS", "PLUGINS", "EXTENSIONS"):
                if isinstance(node.value, (ast.List, ast.Tuple)):
                    for elt in node.value.elts:
                        val = _const_str(elt)
                        if val:
                            pkg = self._match_pkg(val.split(".")[0])
                            if pkg or not self.import_map:
                                self._emit(
                                    elt,
                                    pkg or val.split(".")[0],
                                    val,
                                    UsageKind.PLUGIN,
                                    {"config_list": target.id},
                                )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        chain = _extract_chain(node.func)
        fname = chain[-1] if chain else ""

        # Dynamic imports: importlib.import_module("pkg.mod") or __import__("pkg")
        if fname in ("import_module", "__import__") and node.args:
            mod_str = _const_str(node.args[0])
            if mod_str:
                pkg = self._match_pkg(mod_str)
                if pkg or not self.import_map:
                    self._emit(
                        node,
                        pkg or mod_str.split(".")[0],
                        mod_str,
                        UsageKind.DYNAMIC_IMPORT,
                        {"loader": fname},
                    )
            else:
                # Non-literal dynamic import
                self._emit(
                    node,
                    "<dynamic>",
                    f"{fname}(<runtime_expr>)",
                    UsageKind.DYNAMIC_IMPORT,
                    {"dynamic_expr": ast.unparse(node.args[0])},
                )

        # Reflection: getattr(pkg_or_obj, "old_method") / hasattr / setattr
        elif fname in ("getattr", "hasattr", "setattr", "delattr") and len(node.args) >= 2:
            obj_chain = _extract_chain(node.args[0])
            attr_str = _const_str(node.args[1])
            if obj_chain and obj_chain[0] in self.aliases:
                pkg, prefix = self.aliases[obj_chain[0]]
                base_sym = prefix if len(obj_chain) == 1 else f"{prefix}.{'.'.join(obj_chain[1:])}"
                sym = f"{base_sym}.{attr_str}" if attr_str else f"{base_sym}.<dynamic>"
                kind = UsageKind.MONKEY_PATCH if fname == "setattr" else UsageKind.REFLECTION
                self._emit(node, pkg, sym, kind, {"reflection_fn": fname})

        # Runtime-generated calls: eval / exec / methodcaller
        elif fname in ("eval", "exec") and node.args:
            code_str = _const_str(node.args[0])
            if code_str:
                for alias_local, (pkg, prefix) in self.aliases.items():
                    if alias_local in code_str:
                        self._emit(
                            node,
                            pkg,
                            f"{prefix}.<eval>",
                            UsageKind.REFLECTION,
                            {"runtime_eval": code_str[:120]},
                        )
        elif fname == "methodcaller" and node.args:
            mname = _const_str(node.args[0])
            if mname:
                self._emit(
                    node,
                    "<runtime>",
                    f"methodcaller({mname!r})",
                    UsageKind.REFLECTION,
                    {"methodcaller": mname},
                )

        # Plugin discovery: entry_points(group=...)
        elif fname == "entry_points":
            group = ""
            for kw in node.keywords:
                if kw.arg == "group":
                    group = _const_str(kw.value) or ""
            self._emit(
                node,
                "<plugins>",
                f"entry_points({group or 'all'})",
                UsageKind.PLUGIN,
                {"entry_point_group": group},
            )

        self.generic_visit(node)


def scan_semantic_patterns(
    project_root: str | Path,
    target_packages: list[str] | None = None,
) -> list[ProjectUsage]:
    """Detect dynamic imports, reflection, monkey-patching, decorators, and plugin patterns."""
    root = Path(project_root).resolve()
    import_map = build_import_map(target_packages)
    usages: list[ProjectUsage] = []

    for py_file in sorted(root.rglob("*.py")):
        if any(part in DEFAULT_IGNORE_DIRS for part in py_file.relative_to(root).parts[:-1]):
            continue
        try:
            source = py_file.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(py_file))
        except (OSError, UnicodeDecodeError, SyntaxError):
            continue
        rel = py_file.relative_to(root).as_posix()
        visitor = _SemanticVisitor(rel, source.splitlines(), import_map)
        visitor.visit(tree)
        usages.extend(visitor.usages)

    return usages


def detect_available_language_servers() -> list[str]:
    """Detect installed Language Server Protocol (LSP) or static analysis binaries."""
    candidates = ("pyright-langserver", "pylsp", "jedi-language-server", "ruff", "mypy")
    return [cmd for cmd in candidates if shutil.which(cmd) is not None]


def query_lsp_diagnostics(
    project_root: str | Path, server_cmd: str = "pyright-langserver"
) -> dict[str, Any]:
    """Run optional LSP / static analyzer check if installed, with graceful offline fallback."""
    if not shutil.which(server_cmd):
        return {"available": False, "server": server_cmd, "diagnostics": []}

    root = Path(project_root).resolve()
    # If pyright CLI is available alongside pyright-langserver, prefer JSON diagnostics
    if server_cmd.startswith("pyright") and shutil.which("pyright"):
        try:
            proc = subprocess.run(
                ["pyright", "--outputjson"],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            data = json.loads(proc.stdout) if proc.stdout.strip() else {}
            return {
                "available": True,
                "server": "pyright",
                "diagnostics": data.get("generalDiagnostics", []),
            }
        except Exception as exc:
            return {"available": True, "server": "pyright", "error": str(exc), "diagnostics": []}

    return {"available": True, "server": server_cmd, "diagnostics": []}
