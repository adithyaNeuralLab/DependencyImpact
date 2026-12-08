"""DependencyImpact - Automated Dependency Change Analyzer."""

from .analyzer import analyze_project
from .api_extractor import (
    extract_api_from_installed,
    extract_api_from_source,
    load_api_snapshot,
    save_api_snapshot,
)
from .ast_scanner import ScanResult, scan_project
from .diff_engine import diff_api_snapshots, extract_deprecations_from_snapshot
from .manifest import (
    detect_git_dependency_changes,
    diff_dependencies,
    load_saved_state,
    parse_project_manifests,
    save_state,
)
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
    ParameterSpec,
    ProjectUsage,
    Severity,
    SymbolSpec,
    UsageKind,
)
from .reporter import generate_report
from .watcher import DependencyWatcher, generate_github_action, install_git_hook

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "ApiChange",
    "ApiChangeKind",
    "ApiSnapshot",
    "ChangeType",
    "CompatibilityReport",
    "DependencyChange",
    "DependencySpec",
    "DependencyWatcher",
    "DeprecationInfo",
    "ImpactFinding",
    "ParameterSpec",
    "ProjectUsage",
    "ScanResult",
    "Severity",
    "SymbolSpec",
    "UsageKind",
    "analyze_project",
    "detect_git_dependency_changes",
    "diff_api_snapshots",
    "diff_dependencies",
    "extract_api_from_installed",
    "extract_api_from_source",
    "extract_deprecations_from_snapshot",
    "generate_github_action",
    "generate_report",
    "install_git_hook",
    "load_api_snapshot",
    "load_saved_state",
    "parse_project_manifests",
    "save_api_snapshot",
    "save_state",
    "scan_project",
]
