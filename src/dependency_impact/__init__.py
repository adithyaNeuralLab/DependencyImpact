"""DependencyImpact - Automated Dependency Change, Security & Migration Analyzer."""

from .ai_assistant import MigrationGuidance, generate_ai_migration_assistance
from .analyzer import analyze_project
from .api_extractor import (
    extract_api_from_installed,
    extract_api_from_source,
    load_api_snapshot,
    save_api_snapshot,
)
from .ast_scanner import ScanResult, scan_project
from .changelog_intel import (
    ChangelogInsights,
    enrich_api_changes_with_docs,
    lookup_package_documentation,
    parse_release_notes_text,
)
from .ci_integrations import evaluate_policy, generate_ci_config
from .compat_matrix import build_compatibility_matrix, check_python_specifier
from .config import (
    DependencyImpactConfig,
    PolicyConfig,
    RiskWeights,
    discover_monorepo_workspaces,
    load_config,
)
from .cross_language import scan_cross_language_manifests, scan_cross_language_usages
from .dashboard import collect_repositories_status, create_dashboard_server
from .diff_engine import diff_api_snapshots, extract_deprecations_from_snapshot
from .exporters import (
    export_interactive_dashboard_html,
    export_junit_xml,
    export_sarif,
)
from .health_and_supply_chain import (
    PackageHealthReport,
    SupplyChainFinding,
    analyze_package_health,
    analyze_supply_chain,
    audit_licenses,
    generate_sbom,
)
from .history_and_sim import (
    backup_manifests,
    compute_configurable_risk_score,
    record_scan_history,
    rollback_manifests,
    simulate_upgrade,
)
from .lifecycle import DeprecationLifecycleEntry, analyze_deprecation_lifecycle
from .manifest import (
    detect_git_dependency_changes,
    diff_dependencies,
    load_saved_state,
    parse_manifest_content,
    parse_project_manifests,
    parse_pyproject_text,
    parse_requirements_text,
    save_state,
)
from .migrator import FilePatch, MigrationPlan, apply_migration_plan, generate_migration_plan
from .models import (
    ApiChange,
    ApiChangeKind,
    ApiSnapshot,
    ChangeType,
    CompatibilityReport,
    DependencyChange,
    DependencySpec,
    DeprecationInfo,
    ImpactFinding,
    LicenseFinding,
    ParameterSpec,
    ProjectUsage,
    Severity,
    SymbolSpec,
    UpgradeRecommendation,
    UsageKind,
    VulnerabilityFinding,
)
from .notifications import (
    build_notification_payload,
    send_email_notification,
    send_webhook_notification,
)
from .performance import scan_project_parallel
from .plugins import PluginRegistry, get_plugin_registry
from .recommender import recommend_upgrades
from .regression import (
    BehavioralDiff,
    detect_function_regression,
    detect_object_behavior_changes,
)
from .reporter import generate_report
from .sandbox_runner import (
    SandboxComparisonResult,
    TestRunOutcome,
    compare_sandboxed_runs,
    run_in_isolated_env,
)
from .security import query_osv, scan_vulnerabilities
from .semantic_analyzer import detect_available_language_servers, scan_semantic_patterns
from .usage_intel import UsageIntelligenceReport, analyze_usage_intelligence
from .visualizer import (
    build_dependency_tree,
    render_ascii_tree,
    render_dot_graph,
    render_mermaid_impact_graph,
)
from .watcher import DependencyWatcher, generate_github_action, install_git_hook

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "ApiChange",
    "ApiChangeKind",
    "ApiSnapshot",
    "BehavioralDiff",
    "ChangeType",
    "ChangelogInsights",
    "CompatibilityReport",
    "DependencyChange",
    "DependencyImpactConfig",
    "DependencySpec",
    "DependencyWatcher",
    "DeprecationInfo",
    "DeprecationLifecycleEntry",
    "FilePatch",
    "ImpactFinding",
    "LicenseFinding",
    "MigrationGuidance",
    "MigrationPlan",
    "PackageHealthReport",
    "ParameterSpec",
    "PluginRegistry",
    "PolicyConfig",
    "ProjectUsage",
    "RiskWeights",
    "SandboxComparisonResult",
    "ScanResult",
    "Severity",
    "SupplyChainFinding",
    "SymbolSpec",
    "TestRunOutcome",
    "UpgradeRecommendation",
    "UsageIntelligenceReport",
    "UsageKind",
    "VulnerabilityFinding",
    "analyze_deprecation_lifecycle",
    "analyze_package_health",
    "analyze_project",
    "analyze_supply_chain",
    "analyze_usage_intelligence",
    "apply_migration_plan",
    "audit_licenses",
    "backup_manifests",
    "build_compatibility_matrix",
    "build_dependency_tree",
    "build_notification_payload",
    "check_python_specifier",
    "collect_repositories_status",
    "compare_sandboxed_runs",
    "compute_configurable_risk_score",
    "create_dashboard_server",
    "detect_available_language_servers",
    "detect_function_regression",
    "detect_git_dependency_changes",
    "detect_object_behavior_changes",
    "diff_api_snapshots",
    "diff_dependencies",
    "discover_monorepo_workspaces",
    "enrich_api_changes_with_docs",
    "evaluate_policy",
    "export_interactive_dashboard_html",
    "export_junit_xml",
    "export_sarif",
    "extract_api_from_installed",
    "extract_api_from_source",
    "extract_deprecations_from_snapshot",
    "generate_ai_migration_assistance",
    "generate_ci_config",
    "generate_github_action",
    "generate_migration_plan",
    "generate_report",
    "generate_sbom",
    "get_plugin_registry",
    "install_git_hook",
    "load_api_snapshot",
    "load_config",
    "load_saved_state",
    "lookup_package_documentation",
    "parse_manifest_content",
    "parse_project_manifests",
    "parse_pyproject_text",
    "parse_release_notes_text",
    "parse_requirements_text",
    "query_osv",
    "recommend_upgrades",
    "record_scan_history",
    "render_ascii_tree",
    "render_dot_graph",
    "render_mermaid_impact_graph",
    "rollback_manifests",
    "run_in_isolated_env",
    "save_api_snapshot",
    "save_state",
    "scan_cross_language_manifests",
    "scan_cross_language_usages",
    "scan_project",
    "scan_project_parallel",
    "scan_semantic_patterns",
    "scan_vulnerabilities",
    "send_email_notification",
    "send_webhook_notification",
    "simulate_upgrade",
]
