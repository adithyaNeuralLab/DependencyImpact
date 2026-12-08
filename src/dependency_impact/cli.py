"""Command-line interface for DependencyImpact."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .ai_assistant import generate_ai_migration_assistance
from .analyzer import analyze_project
from .api_extractor import (
    extract_api_from_installed,
    extract_api_from_source,
    save_api_snapshot,
)
from .ci_integrations import evaluate_policy, generate_ci_config
from .compat_matrix import build_compatibility_matrix
from .cross_language import scan_cross_language_manifests
from .dashboard import create_dashboard_server
from .diff_engine import diff_api_snapshots
from .health_and_supply_chain import (
    analyze_package_health,
    analyze_supply_chain,
    audit_licenses,
    generate_sbom,
)
from .history_and_sim import backup_manifests, rollback_manifests, simulate_upgrade
from .manifest import (
    classify_version_change,
    diff_dependencies,
    parse_manifest_content,
    parse_project_manifests,
    save_state,
)
from .migrator import apply_migration_plan, generate_migration_plan
from .models import ApiSnapshot, DependencyChange
from .recommender import recommend_upgrades
from .reporter import generate_report
from .sandbox_runner import compare_sandboxed_runs
from .security import scan_vulnerabilities
from .usage_intel import analyze_usage_intelligence
from .visualizer import build_dependency_tree, render_ascii_tree, render_mermaid_impact_graph
from .watcher import DependencyWatcher


def _infer_format(fmt: str | None, output: str | None) -> str:
    if fmt:
        return fmt
    if output:
        low = output.lower()
        if low.endswith(".sarif") or low.endswith(".sarif.json"):
            return "sarif"
        if low.endswith(".xml"):
            return "junit"
        if low.endswith(".json"):
            return "json"
        if low.endswith((".html", ".htm")):
            return "html"
        if low.endswith((".md", ".markdown")):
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
            source_pairs = {args.package: (Path(args.old_source), Path(args.new_source))}

    report = analyze_project(
        project_root,
        dependency_changes=dep_changes,
        source_pairs=source_pairs,
        git_base=args.git_base,
        include_security=args.security or args.full,
        include_licenses=args.licenses or args.full,
        include_recommendations=args.recommend or args.full,
        record_history=args.record_history,
        offline=args.offline,
    )

    fmt = _infer_format(args.format, args.output)
    rendered = generate_report(report, fmt=fmt, output_path=args.output)
    if args.output:
        print(f"Report written to {args.output}")
    else:
        print(rendered)

    if args.save_state:
        save_state(project_root, parse_project_manifests(project_root))

    if args.fail_on_breaking:
        passed, _ = evaluate_policy(report)
        if not passed:
            return 1
    return 0


def _cmd_snapshot(args: argparse.Namespace) -> int:
    project_root = Path(args.project).resolve()
    deps = parse_project_manifests(project_root)
    state_file = save_state(project_root, deps)
    backup_dir = backup_manifests(project_root)

    target_pkgs = args.packages if args.packages else [d.name for d in deps.values()]
    snapped: list[str] = []
    for pkg in target_pkgs:
        snap = extract_api_from_installed(pkg)
        if snap is not None:
            save_api_snapshot(project_root, snap)
            snapped.append(f"{pkg} ({snap.version or 'unknown'}, {len(snap.symbols)} symbols)")

    print(f"Saved dependency baseline to {state_file} and manifest backup to {backup_dir}")
    for item in snapped:
        print(f"  - {item}")
    return 0


def _load_source_or_snapshot(path_str: str, pkg_name: str, label: str) -> ApiSnapshot:
    p = Path(path_str)
    if p.is_file() and p.suffix.lower() == ".json":
        return ApiSnapshot.from_dict(json.loads(p.read_text(encoding="utf-8")))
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


def _cmd_audit(args: argparse.Namespace) -> int:
    root = Path(args.project).resolve()
    deps = parse_project_manifests(root)
    cross_deps = scan_cross_language_manifests(root)
    all_deps = {**deps, **cross_deps}

    vulns = scan_vulnerabilities(all_deps, project_root=root, offline=args.offline)
    lics = audit_licenses(deps)
    usage = analyze_usage_intelligence(root)
    matrix = build_compatibility_matrix(deps, offline=args.offline)
    supply = analyze_supply_chain(deps, offline=args.offline)
    health = [analyze_package_health(d.name, offline=args.offline).to_dict() for d in deps.values()]
    recs = recommend_upgrades(deps, vulnerabilities=vulns, project_root=root, offline=args.offline)

    payload = {
        "dependencies_count": len(all_deps),
        "vulnerabilities": [v.to_dict() for v in vulns],
        "licenses": [l.to_dict() for l in lics],
        "usage_intelligence": usage.to_dict(),
        "compatibility_matrix": matrix,
        "supply_chain": [s.to_dict() for s in supply],
        "health": health,
        "recommendations": [r.to_dict() for r in recs],
    }
    if args.format == "json":
        print(json.dumps(payload, indent=2))
    else:
        print(f"Audit complete: {len(all_deps)} dependencies across Python/cross-language manifests")
        print(f"  Vulnerabilities: {len(vulns)}")
        print(f"  Unused packages: {', '.join(usage.unused_packages) or 'none'}")
        print(f"  Supply-chain alerts: {len(supply)}")
        print(f"  Upgrade recommendations: {len(recs)}")
    return 0


def _cmd_sbom(args: argparse.Namespace) -> int:
    root = Path(args.project).resolve()
    deps = parse_project_manifests(root)
    deps.update(scan_cross_language_manifests(root))
    out_text = generate_sbom(root.name, deps, fmt=args.format)
    if args.output:
        Path(args.output).write_text(out_text, encoding="utf-8")
        print(f"SBOM written to {args.output}")
    else:
        print(out_text)
    return 0


def _cmd_migrate(args: argparse.Namespace) -> int:
    root = Path(args.project).resolve()
    report = analyze_project(root, git_base=args.git_base, offline=True)
    plan = generate_migration_plan(report, project_root=root)

    if args.ai:
        guidance = [
            generate_ai_migration_assistance(f, root, offline=args.offline).to_dict()
            for f in report.findings
        ]
        print(json.dumps(guidance, indent=2))
        return 0

    if args.apply:
        if not args.yes:
            print("Refusing to modify files without --yes developer approval.")
            return 1
        updated = apply_migration_plan(plan, approved=True)
        print(f"Applied patches to {len(updated)} file(s): {', '.join(updated)}")
        return 0

    print(plan.combined_diff or "No automated line patches generated.")
    return 0


def _cmd_simulate(args: argparse.Namespace) -> int:
    root = Path(args.project).resolve()
    upgrades: dict[str, str] = {}
    for item in args.upgrade:
        if "==" in item:
            pkg, ver = item.split("==", 1)
            upgrades[pkg.strip()] = ver.strip()
    result = simulate_upgrade(root, upgrades)
    print(json.dumps(result, indent=2))
    return 0 if result["safe_to_proceed"] else 1


def _cmd_rollback(args: argparse.Namespace) -> int:
    root = Path(args.project).resolve()
    res = rollback_manifests(root, backup_dir=args.backup_dir)
    print(json.dumps(res, indent=2))
    return 0 if not res.get("error") else 1


def _cmd_sandbox(args: argparse.Namespace) -> int:
    root = Path(args.project).resolve()
    res = compare_sandboxed_runs(
        root,
        old_specs=args.old_specs,
        new_specs=args.new_specs,
        test_command=args.test_cmd.split() if args.test_cmd else None,
        create_venv=not args.no_venv,
    )
    print(json.dumps(res.to_dict(), indent=2))
    return 1 if res.regression_detected else 0


def _cmd_graph(args: argparse.Namespace) -> int:
    root = Path(args.project).resolve()
    if args.kind == "tree":
        deps = parse_project_manifests(root)
        print(render_ascii_tree(build_dependency_tree(deps)))
    else:
        report = analyze_project(root, offline=True)
        print(render_mermaid_impact_graph(report))
    return 0


def _cmd_watch(args: argparse.Namespace) -> int:
    project_root = Path(args.project).resolve()
    fmt = _infer_format(args.format, args.output)
    watcher = DependencyWatcher(
        project_root=project_root,
        report_path=args.output,
        report_format=fmt,
        poll_interval=args.interval,
    )
    watcher.initialize()
    print(f"Watching dependency manifests in {project_root} (interval={args.interval}s)...")
    watcher.watch()
    return 0


def _cmd_init_hook(args: argparse.Namespace) -> int:
    project_root = Path(args.project).resolve()
    out = generate_ci_config(project_root, args.type)
    print(f"Generated CI/hook configuration at {out}")
    return 0


def _cmd_dashboard(args: argparse.Namespace) -> int:
    repos = args.repos or ["."]
    srv = create_dashboard_server(repos, host=args.host, port=args.port)
    print(f"Serving DependencyImpact dashboard on http://{args.host}:{args.port} (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dependency-impact",
        description="DependencyImpact: Automated Dependency Change, Vulnerability & Migration Analyzer.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # scan
    p_scan = sub.add_parser("scan", help="Scan project for impact of updated dependencies.")
    p_scan.add_argument("project", nargs="?", default=".")
    p_scan.add_argument("--old-manifest")
    p_scan.add_argument("--new-manifest")
    p_scan.add_argument("--git-base", default=None)
    p_scan.add_argument("--package")
    p_scan.add_argument("--old-version")
    p_scan.add_argument("--new-version")
    p_scan.add_argument("--old-source")
    p_scan.add_argument("--new-source")
    p_scan.add_argument("--format", choices=["text", "markdown", "json", "html", "sarif", "junit"])
    p_scan.add_argument("-o", "--output")
    p_scan.add_argument("--security", action="store_true")
    p_scan.add_argument("--licenses", action="store_true")
    p_scan.add_argument("--recommend", action="store_true")
    p_scan.add_argument("--full", action="store_true")
    p_scan.add_argument("--record-history", action="store_true")
    p_scan.add_argument("--offline", action="store_true")
    p_scan.add_argument("--save-state", action="store_true")
    p_scan.add_argument("--fail-on-breaking", action="store_true")
    p_scan.set_defaults(func=_cmd_scan)

    # snapshot
    p_snap = sub.add_parser("snapshot", help="Save manifest baseline, lock backup & API snapshots.")
    p_snap.add_argument("project", nargs="?", default=".")
    p_snap.add_argument("--packages", nargs="*")
    p_snap.set_defaults(func=_cmd_snapshot)

    # diff
    p_diff = sub.add_parser("diff", help="Compare two package source directories or snapshot JSONs.")
    p_diff.add_argument("old_target")
    p_diff.add_argument("new_target")
    p_diff.add_argument("--package", required=True)
    p_diff.add_argument("--format", choices=["text", "json"], default="text")
    p_diff.set_defaults(func=_cmd_diff)

    # audit
    p_audit = sub.add_parser("audit", help="Run vulnerability, license, health, usage, and compatibility matrix audit.")
    p_audit.add_argument("project", nargs="?", default=".")
    p_audit.add_argument("--offline", action="store_true")
    p_audit.add_argument("--format", choices=["text", "json"], default="text")
    p_audit.set_defaults(func=_cmd_audit)

    # sbom
    p_sbom = sub.add_parser("sbom", help="Generate CycloneDX or SPDX Software Bill of Materials.")
    p_sbom.add_argument("project", nargs="?", default=".")
    p_sbom.add_argument("--format", choices=["cyclonedx", "spdx"], default="cyclonedx")
    p_sbom.add_argument("-o", "--output")
    p_sbom.set_defaults(func=_cmd_sbom)

    # migrate
    p_mig = sub.add_parser("migrate", help="Generate or apply migration patches and AI guidance.")
    p_mig.add_argument("project", nargs="?", default=".")
    p_mig.add_argument("--git-base", default=None)
    p_mig.add_argument("--apply", action="store_true")
    p_mig.add_argument("--yes", action="store_true", help="Approve applying generated patches.")
    p_mig.add_argument("--ai", action="store_true", help="Output contextual migration guidance.")
    p_mig.add_argument("--offline", action="store_true")
    p_mig.set_defaults(func=_cmd_migrate)

    # simulate
    p_sim = sub.add_parser("simulate", help="Simulate multi-package upgrades before installation.")
    p_sim.add_argument("project", nargs="?", default=".")
    p_sim.add_argument("--upgrade", nargs="+", required=True, help="Pairs like pkg==2.0.0")
    p_sim.set_defaults(func=_cmd_simulate)

    # rollback
    p_rb = sub.add_parser("rollback", help="Restore manifests/lockfiles from backup.")
    p_rb.add_argument("project", nargs="?", default=".")
    p_rb.add_argument("--backup-dir")
    p_rb.set_defaults(func=_cmd_rollback)

    # sandbox
    p_sbx = sub.add_parser("sandbox", help="Run tests in isolated environments comparing old vs new deps.")
    p_sbx.add_argument("project", nargs="?", default=".")
    p_sbx.add_argument("--old-specs", nargs="*")
    p_sbx.add_argument("--new-specs", nargs="*")
    p_sbx.add_argument("--test-cmd")
    p_sbx.add_argument("--no-venv", action="store_true")
    p_sbx.set_defaults(func=_cmd_sandbox)

    # graph
    p_graph = sub.add_parser("graph", help="Render dependency tree or Mermaid call-chain diagram.")
    p_graph.add_argument("project", nargs="?", default=".")
    p_graph.add_argument("--kind", choices=["tree", "mermaid"], default="tree")
    p_graph.set_defaults(func=_cmd_graph)

    # watch
    p_watch = sub.add_parser("watch", help="Watch project dependency manifests and auto-scan on changes.")
    p_watch.add_argument("project", nargs="?", default=".")
    p_watch.add_argument("--interval", type=float, default=2.0)
    p_watch.add_argument("--format", choices=["text", "markdown", "json", "html", "sarif", "junit"], default="markdown")
    p_watch.add_argument("-o", "--output")
    p_watch.set_defaults(func=_cmd_watch)

    # init-hook
    p_hook = sub.add_parser("init-hook", help="Generate CI/CD or pre-commit integration.")
    p_hook.add_argument("project", nargs="?", default=".")
    p_hook.add_argument(
        "--type",
        choices=["github-actions", "gitlab", "jenkins", "azure-devops", "pre-commit"],
        default="github-actions",
    )
    p_hook.set_defaults(func=_cmd_init_hook)

    # dashboard
    p_dash = sub.add_parser("dashboard", help="Launch centralized multi-repository web dashboard.")
    p_dash.add_argument("repos", nargs="*")
    p_dash.add_argument("--host", default="127.0.0.1")
    p_dash.add_argument("--port", type=int, default=8765)
    p_dash.set_defaults(func=_cmd_dashboard)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
