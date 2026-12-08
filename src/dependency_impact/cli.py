"""Command-line interface for DependencyImpact."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .analyzer import analyze_project
from .api_extractor import (
    extract_api_from_installed,
    extract_api_from_source,
    save_api_snapshot,
)
from .diff_engine import diff_api_snapshots
from .manifest import (
    classify_version_change,
    diff_dependencies,
    parse_manifest_content,
    parse_project_manifests,
    save_state,
)
from .models import ApiSnapshot, DependencyChange
from .reporter import generate_report
from .watcher import DependencyWatcher, generate_github_action, install_git_hook


def _infer_format(fmt: str | None, output: str | None) -> str:
    if fmt:
        return fmt
    if output:
        suffix = Path(output).suffix.lower()
        if suffix == ".json":
            return "json"
        if suffix in (".html", ".htm"):
            return "html"
        if suffix in (".md", ".markdown"):
            return "markdown"
    return "text"


def _cmd_scan(args: argparse.Namespace) -> int:
    project_root = Path(args.project).resolve()
    dep_changes: list[DependencyChange] | None = None
    source_pairs: dict[str, tuple[Path, Path]] | None = None

    if args.old_manifest and args.new_manifest:
        old_p = Path(args.old_manifest)
        new_p = Path(args.new_manifest)
        old_deps = parse_manifest_content(old_p.name, old_p.read_text(encoding="utf-8"))
        new_deps = parse_manifest_content(new_p.name, new_p.read_text(encoding="utf-8"))
        dep_changes = diff_dependencies(old_deps, new_deps)
    elif args.package:
        old_v = args.old_version or ""
        new_v = args.new_version or ""
        dep_changes = [
            DependencyChange(
                package=args.package,
                old_version=old_v or None,
                new_version=new_v or None,
                change_type=classify_version_change(old_v or None, new_v or None),
            )
        ]
        if args.old_source and args.new_source:
            source_pairs = {
                args.package: (Path(args.old_source), Path(args.new_source))
            }

    report = analyze_project(
        project_root,
        dependency_changes=dep_changes,
        source_pairs=source_pairs,
        git_base=args.git_base,
    )

    fmt = _infer_format(args.format, args.output)
    rendered = generate_report(report, fmt=fmt, output_path=args.output)
    if args.output:
        print(f"Report written to {args.output}")
    else:
        print(rendered)

    if args.save_state:
        current = parse_project_manifests(project_root)
        save_state(project_root, current)

    if args.fail_on_breaking and report.breaking_count > 0:
        return 1
    return 0


def _cmd_snapshot(args: argparse.Namespace) -> int:
    project_root = Path(args.project).resolve()
    deps = parse_project_manifests(project_root)
    state_file = save_state(project_root, deps)

    target_pkgs = args.packages if args.packages else [d.name for d in deps.values()]
    snapped: list[str] = []
    for pkg in target_pkgs:
        snap = extract_api_from_installed(pkg)
        if snap is not None:
            save_api_snapshot(project_root, snap)
            snapped.append(f"{pkg} ({snap.version or 'unknown'}, {len(snap.symbols)} symbols)")

    print(f"Saved dependency baseline to {state_file}")
    if snapped:
        print("Captured API snapshots:")
        for item in snapped:
            print(f"  - {item}")
    else:
        print("No installed dependency packages matched for API snapshot capture.")
    return 0


def _load_source_or_snapshot(path_str: str, pkg_name: str, label: str) -> ApiSnapshot:
    p = Path(path_str)
    if p.is_file() and p.suffix.lower() == ".json":
        data = json.loads(p.read_text(encoding="utf-8"))
        return ApiSnapshot.from_dict(data)
    return extract_api_from_source(p, package_name=pkg_name, version=label)


def _cmd_diff(args: argparse.Namespace) -> int:
    old_snap = _load_source_or_snapshot(args.old_target, args.package, "old")
    new_snap = _load_source_or_snapshot(args.new_target, args.package, "new")
    changes = diff_api_snapshots(old_snap, new_snap)

    if args.format == "json":
        print(json.dumps([c.to_dict() for c in changes], indent=2))
        return 0

    if not changes:
        print(f"No breaking changes or deprecations detected for {args.package}.")
        return 0

    print(f"API changes for {args.package} ({len(changes)} total):")
    for c in changes:
        print(f"  [{c.severity.value.upper()}] {c.symbol} ({c.change_kind.value})")
        print(f"      {c.description}")
        if c.suggested_fix:
            print(f"      Fix: {c.suggested_fix}")
    return 0


def _cmd_watch(args: argparse.Namespace) -> int:
    project_root = Path(args.project).resolve()
    fmt = _infer_format(args.format, args.output)

    def _on_report(report) -> None:  # type: ignore[no-untyped-def]
        print(
            f"[DependencyImpact] Detected {len(report.dependency_changes)} dependency update(s): "
            f"{report.breaking_count} breaking, {report.warning_count} warnings."
        )

    watcher = DependencyWatcher(
        project_root=project_root,
        report_path=args.output,
        report_format=fmt,
        poll_interval=args.interval,
        on_report=_on_report,
    )
    watcher.initialize()
    print(f"Watching dependency manifests in {project_root} (interval={args.interval}s)...")
    watcher.watch()
    return 0


def _cmd_init_hook(args: argparse.Namespace) -> int:
    project_root = Path(args.project).resolve()
    if args.type == "github-action":
        out = generate_github_action(project_root)
        print(f"Generated GitHub Actions workflow at {out}")
    else:
        out = install_git_hook(project_root, hook_name=args.hook_name)
        print(f"Installed git hook at {out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dependency-impact",
        description="Automated Dependency Change Analyzer: detects breaking changes, affected functions, deprecated APIs, and suggests fixes.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # scan
    p_scan = sub.add_parser("scan", help="Scan project for impact of updated dependencies.")
    p_scan.add_argument("project", nargs="?", default=".", help="Project root directory (default: .)")
    p_scan.add_argument("--old-manifest", help="Path to old requirements/pyproject manifest.")
    p_scan.add_argument("--new-manifest", help="Path to new requirements/pyproject manifest.")
    p_scan.add_argument("--git-base", default=None, help="Git ref to compare manifests against (e.g. HEAD~1).")
    p_scan.add_argument("--package", help="Explicit package name to analyze.")
    p_scan.add_argument("--old-version", help="Old version for --package.")
    p_scan.add_argument("--new-version", help="New version for --package.")
    p_scan.add_argument("--old-source", help="Old package source directory for AST API diff.")
    p_scan.add_argument("--new-source", help="New package source directory for AST API diff.")
    p_scan.add_argument("--format", choices=["text", "markdown", "json", "html"], help="Output format.")
    p_scan.add_argument("-o", "--output", help="Write report to file path.")
    p_scan.add_argument("--save-state", action="store_true", help="Save current manifest baseline after scanning.")
    p_scan.add_argument("--fail-on-breaking", action="store_true", help="Exit with code 1 if breaking changes affect the project.")
    p_scan.set_defaults(func=_cmd_scan)

    # snapshot
    p_snap = sub.add_parser("snapshot", help="Save current manifest baseline and installed API snapshots.")
    p_snap.add_argument("project", nargs="?", default=".", help="Project root directory (default: .)")
    p_snap.add_argument("--packages", nargs="*", help="Specific package names to snapshot.")
    p_snap.set_defaults(func=_cmd_snapshot)

    # diff
    p_diff = sub.add_parser("diff", help="Compare two package source directories or snapshot JSON files.")
    p_diff.add_argument("old_target", help="Old package directory or snapshot JSON.")
    p_diff.add_argument("new_target", help="New package directory or snapshot JSON.")
    p_diff.add_argument("--package", required=True, help="Package name.")
    p_diff.add_argument("--format", choices=["text", "json"], default="text", help="Output format.")
    p_diff.set_defaults(func=_cmd_diff)

    # watch
    p_watch = sub.add_parser("watch", help="Watch project dependency manifests and auto-scan on changes.")
    p_watch.add_argument("project", nargs="?", default=".", help="Project root directory (default: .)")
    p_watch.add_argument("--interval", type=float, default=2.0, help="Polling interval in seconds.")
    p_watch.add_argument("--format", choices=["text", "markdown", "json", "html"], default="markdown", help="Report format.")
    p_watch.add_argument("-o", "--output", help="Output report file path.")
    p_watch.set_defaults(func=_cmd_watch)

    # init-hook
    p_hook = sub.add_parser("init-hook", help="Install a Git hook or GitHub Actions workflow for automated scans.")
    p_hook.add_argument("project", nargs="?", default=".", help="Project root directory (default: .)")
    p_hook.add_argument("--type", choices=["git", "github-action"], default="git", help="Automation type.")
    p_hook.add_argument("--hook-name", default="post-merge", help="Git hook name (default: post-merge).")
    p_hook.set_defaults(func=_cmd_init_hook)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
