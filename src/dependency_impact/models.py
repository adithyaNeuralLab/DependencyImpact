"""Core data models for DependencyImpact."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Impact severity levels."""

    BREAKING = "breaking"
    WARNING = "warning"
    INFO = "info"


class ChangeType(str, Enum):
    """Version change classification."""

    MAJOR = "major"
    MINOR = "minor"
    PATCH = "patch"
    ADDED = "added"
    REMOVED = "removed"
    UPDATED = "updated"
    UNKNOWN = "unknown"


class ApiChangeKind(str, Enum):
    """Specific API-level change categories."""

    REMOVED = "removed"
    RENAMED = "renamed"
    SIGNATURE_CHANGED = "signature_changed"
    PARAM_REMOVED = "param_removed"
    PARAM_REQUIRED_ADDED = "param_required_added"
    PARAM_RENAMED = "param_renamed"
    PARAM_REORDERED = "param_reordered"
    DEPRECATED = "deprecated"
    BEHAVIOR_CHANGED = "behavior_changed"
    ADDED = "added"


class UsageKind(str, Enum):
    """How a project references an external dependency symbol."""

    IMPORT = "import"
    FROM_IMPORT = "from_import"
    CALL = "call"
    ATTRIBUTE = "attribute"
    INHERITANCE = "inheritance"


@dataclass
class DependencySpec:
    """Parsed dependency specification from a manifest."""

    name: str
    normalized_name: str
    version_spec: str = ""
    pinned_version: str = ""
    source: str = ""


@dataclass
class DependencyChange:
    """Represents a detected version or presence change for a dependency."""

    package: str
    old_version: str | None = None
    new_version: str | None = None
    change_type: ChangeType = ChangeType.UNKNOWN
    source_file: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["change_type"] = self.change_type.value
        return data


@dataclass
class ParameterSpec:
    """Function/method parameter specification."""

    name: str
    kind: str = "POSITIONAL_OR_KEYWORD"  # POSITIONAL_ONLY, POSITIONAL_OR_KEYWORD, VAR_POSITIONAL, KEYWORD_ONLY, VAR_KEYWORD
    has_default: bool = False
    default_repr: str | None = None
    annotation: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ParameterSpec:
        return cls(**data)


@dataclass
class DeprecationInfo:
    """Metadata about a deprecated API symbol."""

    message: str = ""
    since: str | None = None
    remove_in: str | None = None
    replacement: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DeprecationInfo:
        return cls(**data)


@dataclass
class SymbolSpec:
    """Public API symbol specification extracted from source or runtime."""

    qualname: str
    kind: str  # function, class, method, attribute, module
    parameters: list[ParameterSpec] = field(default_factory=list)
    return_annotation: str | None = None
    bases: list[str] = field(default_factory=list)
    docstring: str = ""
    deprecated: DeprecationInfo | None = None
    source_file: str = ""
    line: int = 0

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        if self.deprecated is not None:
            data["deprecated"] = self.deprecated.to_dict()
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SymbolSpec:
        params = [ParameterSpec.from_dict(p) for p in data.get("parameters", [])]
        dep_raw = data.get("deprecated")
        dep = DeprecationInfo.from_dict(dep_raw) if dep_raw else None
        return cls(
            qualname=data["qualname"],
            kind=data["kind"],
            parameters=params,
            return_annotation=data.get("return_annotation"),
            bases=data.get("bases", []),
            docstring=data.get("docstring", ""),
            deprecated=dep,
            source_file=data.get("source_file", ""),
            line=data.get("line", 0),
        )


@dataclass
class ApiSnapshot:
    """Snapshot of a package's public API at a specific version."""

    package: str
    version: str = ""
    symbols: dict[str, SymbolSpec] = field(default_factory=dict)
    captured_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "package": self.package,
            "version": self.version,
            "captured_at": self.captured_at,
            "symbols": {k: v.to_dict() for k, v in self.symbols.items()},
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ApiSnapshot:
        symbols = {
            k: SymbolSpec.from_dict(v) for k, v in data.get("symbols", {}).items()
        }
        return cls(
            package=data["package"],
            version=data.get("version", ""),
            symbols=symbols,
            captured_at=data.get("captured_at", ""),
        )


@dataclass
class ApiChange:
    """A single breaking, deprecated, or notable API change between versions."""

    package: str
    symbol: str
    change_kind: ApiChangeKind
    severity: Severity
    description: str
    old_signature: str | None = None
    new_signature: str | None = None
    suggested_fix: str = ""
    replacement: str | None = None
    affected_param: str | None = None
    old_version: str | None = None
    new_version: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["change_kind"] = self.change_kind.value
        data["severity"] = self.severity.value
        return data


@dataclass
class ProjectUsage:
    """A usage site in the user's codebase referencing an external dependency."""

    file_path: str
    line: int
    col: int
    package: str
    symbol: str
    usage_kind: UsageKind
    enclosing_function: str = "<module>"
    enclosing_class: str | None = None
    positional_arg_count: int = 0
    keyword_args: list[str] = field(default_factory=list)
    has_star_args: bool = False
    has_double_star_kwargs: bool = False
    snippet: str = ""

    @property
    def qualified_enclosing(self) -> str:
        if self.enclosing_class and self.enclosing_function != "<module>":
            return f"{self.enclosing_class}.{self.enclosing_function}"
        if self.enclosing_class:
            return self.enclosing_class
        return self.enclosing_function

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["usage_kind"] = self.usage_kind.value
        return data


@dataclass
class ImpactFinding:
    """A matched impact where an API change affects a specific project usage."""

    package: str
    symbol: str
    severity: Severity
    change_kind: ApiChangeKind
    file_path: str
    line: int
    affected_function: str
    transitive_callers: list[str] = field(default_factory=list)
    description: str = ""
    suggested_fix: str = ""
    code_snippet: str = ""
    replacement_snippet: str | None = None
    confidence: str = "high"  # high, medium, low

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["change_kind"] = self.change_kind.value
        return data


@dataclass
class CompatibilityReport:
    """Full compatibility report generated after analyzing dependency updates."""

    project_root: str
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    dependency_changes: list[DependencyChange] = field(default_factory=list)
    api_changes: list[ApiChange] = field(default_factory=list)
    findings: list[ImpactFinding] = field(default_factory=list)
    files_scanned: int = 0
    usages_found: int = 0
    affected_functions: list[str] = field(default_factory=list)
    compatibility_status: str = "compatible"  # compatible, warnings, breaking
    risk_score: int = 0  # 0-100

    @property
    def breaking_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.BREAKING)

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.WARNING)

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.INFO)

    def to_dict(self) -> dict[str, Any]:
        return {
            "project_root": self.project_root,
            "generated_at": self.generated_at,
            "compatibility_status": self.compatibility_status,
            "risk_score": self.risk_score,
            "summary": {
                "dependencies_changed": len(self.dependency_changes),
                "api_changes_detected": len(self.api_changes),
                "files_scanned": self.files_scanned,
                "usages_found": self.usages_found,
                "total_findings": len(self.findings),
                "breaking_findings": self.breaking_count,
                "warning_findings": self.warning_count,
                "info_findings": self.info_count,
                "affected_functions_count": len(self.affected_functions),
            },
            "dependency_changes": [d.to_dict() for d in self.dependency_changes],
            "api_changes": [a.to_dict() for a in self.api_changes],
            "affected_functions": self.affected_functions,
            "findings": [f.to_dict() for f in self.findings],
        }
