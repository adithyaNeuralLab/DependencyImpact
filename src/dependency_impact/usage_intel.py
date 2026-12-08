"""Dependency usage intelligence: unused, redundant, dev-misplaced, and missing dependencies."""

from __future__ import annotations

import ast
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .ast_scanner import DEFAULT_IGNORE_DIRS, _collect_python_files
from .manifest import normalize_package_name, parse_project_manifests, resolve_import_names

# Groups of overlapping/redundant libraries in the same functional domain
REDUNDANT_LIBRARY_GROUPS: list[tuple[str, set[str], str]] = [
    ("HTTP Clients", {"requests", "httpx", "aiohttp", "urllib3"}, "Consider standardizing on one HTTP client (e.g. `httpx` or `requests`)."),
    ("YAML Parsers", {"pyyaml", "ruamel-yaml", "strictyaml"}, "Standardize on a single YAML library."),
    ("Postgres Drivers", {"psycopg2", "psycopg2-binary", "psycopg", "asyncpg"}, "Avoid shipping overlapping PostgreSQL drivers unless explicitly needed."),
    ("Date/Time Helpers", {"python-dateutil", "arrow", "pendulum", "maya"}, "Standardize on one date/time library or stdlib `datetime`/`zoneinfo`."),
    ("CLI Frameworks", {"click", "typer", "fire"}, "Multiple CLI libraries declared; consolidate if possible."),
    ("Web Scraping", {"beautifulsoup4", "lxml", "selectolax", "html5lib"}, "Check if multiple HTML parsers are actually required."),
]

DEV_ONLY_PACKAGES = {
    "pytest", "pytest-cov", "pytest-asyncio", "mypy", "ruff", "black", "flake8",
    "isort", "pylint", "coverage", "tox", "nox", "pre-commit", "sphinx", "mkdocs",
}


@dataclass
class UnusedImportFinding:
    file_path: str
    line: int
    imported_name: str
    module: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class UsageIntelligenceReport:
    unused_packages: list[str] = field(default_factory=list)
    unused_imports: list[UnusedImportFinding] = field(default_factory=list)
    redundant_dependencies: list[dict[str, Any]] = field(default_factory=list)
    unnecessary_dev_dependencies: list[str] = field(default_factory=list)
    missing_from_manifest: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "unused_packages": self.unused_packages,
            "unused_imports": [u.to_dict() for u in self.unused_imports],
            "redundant_dependencies": self.redundant_dependencies,
            "unnecessary_dev_dependencies": self.unnecessary_dev_dependencies,
            "missing_from_manifest": self.missing_from_manifest,
        }


def _stdlib_modules() -> set[str]:
    if hasattr(sys, "stdlib_module_names"):
        return set(sys.stdlib_module_names)
    return {"os", "sys", "re", "json", "math", "pathlib", "typing", "datetime", "unittest", "logging", "collections", "itertools", "functools", "subprocess", "ast", "urllib", "http", "io", "time", "uuid", "hashlib", "dataclasses", "enum", "argparse", "tomllib", "xml"}


def _collect_local_packages(py_files: list[Path], root: Path) -> set[str]:
    local: set[str] = set()
    for p in py_files:
        rel = p.relative_to(root)
        local.add(p.stem)
        if len(rel.parts) > 1:
            local.add(rel.parts[0])
            if rel.parts[0] == "src" and len(rel.parts) > 2:
                local.add(rel.parts[1])
    return local


def _collect_type_checking_lines(tree: ast.Module) -> set[int]:
    """Return line numbers of imports nested inside `if TYPE_CHECKING:` blocks."""
    tc_lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.If):
            test_name = ""
            if isinstance(node.test, ast.Name):
                test_name = node.test.id
            elif isinstance(node.test, ast.Attribute):
                test_name = node.test.attr
            if test_name == "TYPE_CHECKING":
                for sub in ast.walk(node):
                    if isinstance(sub, (ast.Import, ast.ImportFrom)):
                        tc_lines.add(sub.lineno)
    return tc_lines


def analyze_usage_intelligence(project_root: str | Path) -> UsageIntelligenceReport:
    """Detect unused packages, unused imports, redundant libs, dev bloat, and undeclared imports."""
    root = Path(project_root).resolve()
    deps = parse_project_manifests(root)
    py_files = _collect_python_files(root)
    stdlib = _stdlib_modules()
    local_mods = _collect_local_packages(py_files, root)

    # Map import top-level -> canonical manifest package
    import_to_manifest: dict[str, str] = {}
    for norm, spec in deps.items():
        for mod in resolve_import_names(spec.name):
            import_to_manifest[mod.split(".")[0]] = norm

    used_manifest_norms: set[str] = set()
    used_in_prod_norms: set[str] = set()
    used_in_tests_norms: set[str] = set()
    unused_imports: list[UnusedImportFinding] = []
    undeclared_imports: dict[str, list[str]] = {}

    for py_file in py_files:
        try:
            source = py_file.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(py_file))
        except (OSError, UnicodeDecodeError, SyntaxError):
            continue

        rel = py_file.relative_to(root).as_posix()
        is_test_file = any(
            part in ("tests", "test") or py_file.name.startswith("test_")
            for part in py_file.relative_to(root).parts
        )

        imported_locals: list[tuple[str, str, int, str]] = []  # (local_name, top_mod, lineno, full)
        referenced_names: set[str] = set()
        tc_lines = _collect_type_checking_lines(tree)

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                if node.lineno in tc_lines:
                    continue
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    local = alias.asname or top
                    imported_locals.append((local, top, node.lineno, alias.name))
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                if node.lineno in tc_lines:
                    continue
                top = node.module.split(".")[0]
                for alias in node.names:
                    if alias.name == "*":
                        # Mark package used
                        if top in import_to_manifest:
                            used_manifest_norms.add(import_to_manifest[top])
                        continue
                    local = alias.asname or alias.name
                    imported_locals.append((local, top, node.lineno, f"{node.module}.{alias.name}"))
            elif isinstance(node, ast.Name):
                referenced_names.add(node.id)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                # Stringified type annotations like "MyType" or "t.Optional[...]"
                for tok in node.value.replace("[", " ").replace("]", " ").replace(",", " ").split():
                    referenced_names.add(tok.split(".")[0])

        # Check __all__ references
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name) and t.id == "__all__" and isinstance(node.value, (ast.List, ast.Tuple)):
                        for elt in node.value.elts:
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                referenced_names.add(elt.value)

        for local, top, lineno, full in imported_locals:
            if top in import_to_manifest:
                norm = import_to_manifest[top]
                used_manifest_norms.add(norm)
                if is_test_file:
                    used_in_tests_norms.add(norm)
                else:
                    used_in_prod_norms.add(norm)
            elif top not in stdlib and top not in local_mods and not top.startswith("_"):
                undeclared_imports.setdefault(top, []).append(f"{rel}:{lineno}")

            if local not in referenced_names:
                unused_imports.append(
                    UnusedImportFinding(
                        file_path=rel,
                        line=lineno,
                        imported_name=local,
                        module=full,
                    )
                )

    unused_packages = sorted(
        spec.name
        for norm, spec in deps.items()
        if norm not in used_manifest_norms and norm not in DEV_ONLY_PACKAGES
    )

    redundant: list[dict[str, Any]] = []
    declared_norms = set(deps.keys())
    for label, group_pkgs, advice in REDUNDANT_LIBRARY_GROUPS:
        present = sorted(declared_norms & group_pkgs)
        if len(present) > 1:
            redundant.append(
                {
                    "category": label,
                    "packages": present,
                    "recommendation": advice,
                }
            )

    unnecessary_dev = sorted(
        spec.name
        for norm, spec in deps.items()
        if (spec.is_dev or norm in DEV_ONLY_PACKAGES)
        and norm not in used_manifest_norms
        and norm not in {"pytest", "pip", "setuptools", "wheel"}
    )

    missing_manifest = [
        {"import_name": mod, "locations": locs[:10]}
        for mod, locs in sorted(undeclared_imports.items())
    ]

    return UsageIntelligenceReport(
        unused_packages=unused_packages,
        unused_imports=unused_imports,
        redundant_dependencies=redundant,
        unnecessary_dev_dependencies=unnecessary_dev,
        missing_from_manifest=missing_manifest,
    )
