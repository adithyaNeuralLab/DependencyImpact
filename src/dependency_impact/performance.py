"""Parallel scanning, incremental AST indexing, caching, and resumable scans."""

from __future__ import annotations

import ast
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from .ast_scanner import (
    DEFAULT_IGNORE_DIRS,
    ScanResult,
    _FileVisitor,
    _collect_python_files,
    build_import_map,
)
from .manifest import STATE_DIR_NAME
from .models import ProjectUsage, UsageKind

AST_CACHE_FILE = "ast_index_cache.json"
CHECKPOINT_FILE = "scan_checkpoint.json"


def _file_digest(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def _scan_single_file(
    py_file: Path,
    root: Path,
    import_map: dict[str, str],
    track_all: bool,
    local_modules: set[str],
) -> tuple[str, str, list[ProjectUsage], list[tuple[str, str]], set[str], str | None]:
    rel_path = py_file.relative_to(root).as_posix()
    try:
        raw_bytes = py_file.read_bytes()
        digest = hashlib.sha256(raw_bytes).hexdigest()
        source = raw_bytes.decode("utf-8")
        tree = ast.parse(source, filename=str(py_file))
    except (OSError, UnicodeDecodeError, SyntaxError) as exc:
        return rel_path, "", [], [], set(), f"{py_file}: {exc}"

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

    visitor = _FileVisitor(rel_path, source.splitlines(), effective_map)
    visitor.visit(tree)
    return (
        rel_path,
        digest,
        visitor.usages,
        visitor.internal_calls,
        visitor.defined_functions,
        None,
    )


def _usage_to_cache(u: ProjectUsage) -> dict[str, Any]:
    return u.to_dict()


def _usage_from_cache(raw: dict[str, Any]) -> ProjectUsage:
    return ProjectUsage(
        file_path=raw["file_path"],
        line=raw["line"],
        col=raw["col"],
        package=raw["package"],
        symbol=raw["symbol"],
        usage_kind=UsageKind(raw["usage_kind"]),
        enclosing_function=raw.get("enclosing_function", "<module>"),
        enclosing_class=raw.get("enclosing_class"),
        positional_arg_count=raw.get("positional_arg_count", 0),
        keyword_args=raw.get("keyword_args", []),
        has_star_args=raw.get("has_star_args", False),
        has_double_star_kwargs=raw.get("has_double_star_kwargs", False),
        snippet=raw.get("snippet", ""),
        metadata=raw.get("metadata", {}),
    )


def scan_project_parallel(
    project_root: str | Path,
    target_packages: list[str] | None = None,
    max_workers: int = 4,
    use_cache: bool = True,
    resumable: bool = True,
) -> ScanResult:
    """Parallel, incremental AST project scanner with SHA-256 cache & resumable checkpoint."""
    root = Path(project_root).resolve()
    result = ScanResult()
    import_map = build_import_map(target_packages)
    track_all = target_packages is None

    py_files = _collect_python_files(root, ignore_dirs=DEFAULT_IGNORE_DIRS)
    local_modules = {p.stem for p in py_files}

    cache_path = root / STATE_DIR_NAME / AST_CACHE_FILE
    checkpoint_path = root / STATE_DIR_NAME / CHECKPOINT_FILE
    target_sig = ",".join(sorted(target_packages or ["*"]))

    cache: dict[str, Any] = {}
    if use_cache and cache_path.is_file():
        try:
            loaded = json.loads(cache_path.read_text(encoding="utf-8"))
            if loaded.get("target_sig") == target_sig:
                cache = loaded.get("files", {})
        except (OSError, json.JSONDecodeError):
            cache = {}

    checkpoint_done: dict[str, Any] = {}
    if resumable and checkpoint_path.is_file():
        try:
            cp = json.loads(checkpoint_path.read_text(encoding="utf-8"))
            if cp.get("target_sig") == target_sig:
                checkpoint_done = cp.get("completed", {})
        except (OSError, json.JSONDecodeError):
            checkpoint_done = {}

    to_scan: list[Path] = []
    new_cache: dict[str, Any] = {}

    for py_file in py_files:
        rel = py_file.relative_to(root).as_posix()
        try:
            digest = _file_digest(py_file)
        except OSError:
            to_scan.append(py_file)
            continue

        cached_entry = checkpoint_done.get(rel) or cache.get(rel)
        if cached_entry and cached_entry.get("sha256") == digest:
            result.files_scanned += 1
            for u_raw in cached_entry.get("usages", []):
                result.usages.append(_usage_from_cache(u_raw))
            for caller, callee in cached_entry.get("calls", []):
                if caller != "<module>":
                    result.reverse_call_graph.setdefault(callee, set()).add(caller)
            result.defined_functions.update(cached_entry.get("defined_functions", []))
            new_cache[rel] = cached_entry
        else:
            to_scan.append(py_file)

    if to_scan:
        with ThreadPoolExecutor(max_workers=max(1, max_workers)) as pool:
            futures = {
                pool.submit(
                    _scan_single_file,
                    f,
                    root,
                    import_map,
                    track_all,
                    local_modules,
                ): f
                for f in to_scan
            }
            for fut in as_completed(futures):
                rel, digest, usages, calls, defs, err = fut.result()
                if err:
                    result.errors.append(err)
                    continue
                result.files_scanned += 1
                result.usages.extend(usages)
                result.defined_functions.update(defs)
                for caller, callee in calls:
                    if caller != "<module>":
                        result.reverse_call_graph.setdefault(callee, set()).add(caller)
                entry = {
                    "sha256": digest,
                    "usages": [_usage_to_cache(u) for u in usages],
                    "calls": calls,
                    "defined_functions": sorted(defs),
                }
                new_cache[rel] = entry
                if resumable:
                    checkpoint_done[rel] = entry

    if use_cache:
        try:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            cache_path.write_text(
                json.dumps({"target_sig": target_sig, "files": new_cache}),
                encoding="utf-8",
            )
        except OSError:
            pass

    if resumable and checkpoint_path.is_file():
        try:
            checkpoint_path.unlink()
        except OSError:
            pass

    return result
