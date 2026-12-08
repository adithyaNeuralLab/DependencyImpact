"""Transitive dependency impact visualization: trees, reverse graphs, call chains."""

from __future__ import annotations

import importlib.metadata as importlib_metadata
import re
from typing import Any

from .manifest import normalize_package_name
from .models import CompatibilityReport, DependencySpec


def build_dependency_tree(
    deps: dict[str, DependencySpec], max_depth: int = 3
) -> dict[str, Any]:
    """Build a nested transitive dependency tree from installed package metadata."""
    def _expand(pkg: str, depth: int, seen: set[str]) -> dict[str, Any]:
        node: dict[str, Any] = {"name": pkg, "version": "", "children": []}
        try:
            dist = importlib_metadata.distribution(pkg)
            node["version"] = dist.version
            if depth >= max_depth:
                return node
            for req_str in dist.requires or []:
                if "extra ==" in req_str:
                    continue
                dep_name = re.split(r"[ ;<>=!~\[@]", req_str.strip(), maxsplit=1)[0]
                if not dep_name:
                    continue
                norm = normalize_package_name(dep_name)
                if norm not in seen:
                    node["children"].append(_expand(dep_name, depth + 1, seen | {norm}))
        except importlib_metadata.PackageNotFoundError:
            pass
        return node

    return {
        "root": "project",
        "dependencies": [
            _expand(spec.name, 0, {spec.normalized_name})
            for spec in sorted(deps.values(), key=lambda s: s.normalized_name)
        ],
    }


def render_ascii_tree(tree: dict[str, Any]) -> str:
    """Render a dependency tree as readable ASCII art."""
    lines = [tree.get("root", "project")]

    def _walk(children: list[dict[str, Any]], prefix: str) -> None:
        for i, child in enumerate(children):
            is_last = i == len(children) - 1
            conn = "`-- " if is_last else "|-- "
            ver = f" ({child['version']})" if child.get("version") else ""
            lines.append(f"{prefix}{conn}{child['name']}{ver}")
            ext = "    " if is_last else "|   "
            _walk(child.get("children", []), prefix + ext)

    _walk(tree.get("dependencies", []), "")
    return "\n".join(lines)


def render_mermaid_impact_graph(report: CompatibilityReport) -> str:
    """Render affected-module map and function-level call chains as a Mermaid diagram."""
    lines = ["flowchart LR"]
    seen_edges: set[str] = set()

    def _id(label: str) -> str:
        return re.sub(r"[^A-Za-z0-9_]", "_", label)

    for f in report.findings:
        pkg_id = f"pkg_{_id(f.package)}"
        sym_id = f"sym_{_id(f.symbol)}"
        mod_id = f"mod_{_id(f.file_path)}"
        fn_id = f"fn_{_id(f.file_path + '_' + f.affected_function)}"

        edges = [
            f'  {pkg_id}["{f.package}"] --> {sym_id}["{f.symbol}"]',
            f'  {sym_id} -->|"{f.severity.value}"| {fn_id}["{f.affected_function} ({f.file_path}:{f.line})"]',
            f'  {mod_id}["{f.file_path}"] --- {fn_id}',
        ]
        prev = fn_id
        for caller in f.transitive_callers:
            c_id = f"caller_{_id(caller)}"
            edges.append(f'  {prev} --> {c_id}["{caller}"]')
            prev = c_id

        for e in edges:
            if e not in seen_edges:
                seen_edges.add(e)
                lines.append(e)

    if len(lines) == 1:
        lines.append('  project["Project"] --> ok["No Affected Call Chains"]')
    return "\n".join(lines)


def render_dot_graph(report: CompatibilityReport) -> str:
    """Render reverse dependency & function call-chain graph in Graphviz DOT format."""
    lines = ["digraph DependencyImpact {", '  rankdir=LR;', '  node [shape=box];']
    seen: set[str] = set()
    for f in report.findings:
        e1 = f'  "{f.package}" -> "{f.symbol}";'
        e2 = f'  "{f.symbol}" -> "{f.affected_function}" [label="{f.severity.value}"];'
        for e in (e1, e2):
            if e not in seen:
                seen.add(e)
                lines.append(e)
        prev = f.affected_function
        for caller in f.transitive_callers:
            ec = f'  "{prev}" -> "{caller}";'
            if ec not in seen:
                seen.add(ec)
                lines.append(ec)
            prev = caller
    lines.append("}")
    return "\n".join(lines)
