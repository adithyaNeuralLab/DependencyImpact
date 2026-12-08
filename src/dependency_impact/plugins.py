"""Extensible plugin architecture for DependencyImpact."""

from __future__ import annotations

import importlib.metadata as importlib_metadata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Protocol

from .models import (
    ApiChange,
    ApiSnapshot,
    CompatibilityReport,
    DependencySpec,
    VulnerabilityFinding,
)


class LanguageParserPlugin(Protocol):
    """Plugin interface for custom language manifest and usage parsers."""

    name: str
    ecosystems: tuple[str, ...]

    def detect_manifests(self, project_root: Path) -> list[Path]: ...
    def parse_manifest(self, manifest_path: Path) -> dict[str, DependencySpec]: ...


class VulnerabilityDbPlugin(Protocol):
    """Plugin interface for custom vulnerability databases."""

    name: str

    def query(
        self, package: str, version: str, ecosystem: str = "PyPI"
    ) -> list[VulnerabilityFinding]: ...


class ApiExtractorPlugin(Protocol):
    """Plugin interface for custom API extractors."""

    name: str

    def extract(self, source_path: Path, package: str, version: str) -> ApiSnapshot: ...


class PolicyPlugin(Protocol):
    """Plugin interface for organization-specific compatibility policies."""

    name: str

    def evaluate(self, report: CompatibilityReport) -> tuple[bool, list[str]]: ...


@dataclass
class PluginRegistry:
    """Central registry for DependencyImpact plugins."""

    language_parsers: dict[str, Any] = field(default_factory=dict)
    package_registries: dict[str, Callable[..., dict[str, Any]]] = field(default_factory=dict)
    api_extractors: dict[str, Any] = field(default_factory=dict)
    migration_rules: list[Any] = field(default_factory=list)
    vulnerability_dbs: dict[str, Any] = field(default_factory=dict)
    ci_generators: dict[str, Callable[[Path], Path]] = field(default_factory=dict)
    policies: dict[str, Any] = field(default_factory=dict)

    def register_language_parser(self, name: str, parser: Any) -> None:
        self.language_parsers[name] = parser

    def register_package_registry(
        self, name: str, fetcher: Callable[..., dict[str, Any]]
    ) -> None:
        self.package_registries[name] = fetcher

    def register_api_extractor(self, name: str, extractor: Any) -> None:
        self.api_extractors[name] = extractor

    def register_migration_rule(self, rule: Any) -> None:
        self.migration_rules.append(rule)

    def register_vulnerability_db(self, name: str, db: Any) -> None:
        self.vulnerability_dbs[name] = db

    def register_ci_generator(
        self, name: str, generator: Callable[[Path], Path]
    ) -> None:
        self.ci_generators[name] = generator

    def register_policy(self, name: str, policy: Any) -> None:
        self.policies[name] = policy

    def load_entrypoint_plugins(
        self, group: str = "dependency_impact.plugins"
    ) -> list[str]:
        """Discover and invoke installed entry-point plugins (`register(registry)`)."""
        loaded: list[str] = []
        try:
            eps = importlib_metadata.entry_points(group=group)
        except TypeError:
            eps = importlib_metadata.entry_points().get(group, [])  # type: ignore[assignment]
        for ep in eps:
            try:
                plugin_fn = ep.load()
                if callable(plugin_fn):
                    plugin_fn(self)
                    loaded.append(ep.name)
            except Exception:
                continue
        return loaded

    def summary(self) -> dict[str, int]:
        return {
            "language_parsers": len(self.language_parsers),
            "package_registries": len(self.package_registries),
            "api_extractors": len(self.api_extractors),
            "migration_rules": len(self.migration_rules),
            "vulnerability_dbs": len(self.vulnerability_dbs),
            "ci_generators": len(self.ci_generators),
            "policies": len(self.policies),
        }


DEFAULT_REGISTRY = PluginRegistry()


def get_plugin_registry() -> PluginRegistry:
    """Return the global DependencyImpact plugin registry."""
    return DEFAULT_REGISTRY
