"""Release-note, changelog intelligence, and official documentation lookup."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any

from .models import ApiChange, ProjectUsage

BREAKING_LINE_RE = re.compile(
    r"(?:breaking|removed|dropped|incompatible|renamed|replaced|no longer)", re.IGNORECASE
)
DEPRECATION_LINE_RE = re.compile(r"(?:deprecat|will be removed|pending removal)", re.IGNORECASE)
ADDED_LINE_RE = re.compile(r"(?:added|introduced|new feature|new api|support for)", re.IGNORECASE)
SYMBOL_BACKTICK_RE = re.compile(r"`([A-Za-z_][A-Za-z0-9_.]*(?:\(\))?)`")


@dataclass
class ChangelogInsights:
    """Extracted release notes, categorized changes, and documentation links."""

    package: str
    version: str = ""
    homepage_url: str = ""
    docs_url: str = ""
    changelog_url: str = ""
    repository_url: str = ""
    release_url: str = ""
    breaking_notes: list[str] = field(default_factory=list)
    deprecation_notes: list[str] = field(default_factory=list)
    new_api_notes: list[str] = field(default_factory=list)
    migration_notes: list[str] = field(default_factory=list)
    matched_project_usages: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _fetch_json(url: str, timeout: float = 5.0) -> Any:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "DependencyImpact/1.0", "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def parse_release_notes_text(
    package: str,
    notes_text: str,
    version: str = "",
    project_usages: list[ProjectUsage] | None = None,
) -> ChangelogInsights:
    """Parse markdown/RST release notes into breaking, deprecation, migration, and new API notes."""
    insights = ChangelogInsights(package=package, version=version)

    for raw_line in notes_text.splitlines():
        line = raw_line.strip().lstrip("-*• ").strip()
        if not line or len(line) < 8:
            continue
        if BREAKING_LINE_RE.search(line):
            insights.breaking_notes.append(line)
        if DEPRECATION_LINE_RE.search(line):
            insights.deprecation_notes.append(line)
        if ADDED_LINE_RE.search(line):
            insights.new_api_notes.append(line)
        if any(k in line.lower() for k in ("migrate", "migration", "instead", "upgrade to", "replace")):
            insights.migration_notes.append(line)

    if project_usages:
        all_notes = insights.breaking_notes + insights.deprecation_notes
        for note in all_notes:
            mentioned = SYMBOL_BACKTICK_RE.findall(note)
            for sym in mentioned:
                clean_sym = sym.rstrip("()")
                for u in project_usages:
                    if clean_sym in u.symbol or u.symbol.endswith(f".{clean_sym}"):
                        insights.matched_project_usages.append(
                            {
                                "note": note,
                                "symbol": u.symbol,
                                "file": f"{u.file_path}:{u.line}",
                                "function": u.qualified_enclosing,
                            }
                        )
    return insights


def lookup_package_documentation(
    package: str,
    version: str = "",
    offline: bool = False,
    project_usages: list[ProjectUsage] | None = None,
) -> ChangelogInsights:
    """Lookup PyPI project URLs, docs, GitHub releases, and parse release notes."""
    insights = ChangelogInsights(
        package=package,
        version=version,
        docs_url=f"https://pypi.org/project/{package}/",
    )
    if offline:
        return insights

    try:
        data = _fetch_json(f"https://pypi.org/pypi/{package}/json")
    except (urllib.error.URLError, OSError, ValueError):
        return insights

    info = data.get("info", {})
    urls = info.get("project_urls") or {}
    insights.homepage_url = str(info.get("home_page") or urls.get("Homepage") or "")
    insights.docs_url = str(
        info.get("docs_url")
        or urls.get("Documentation")
        or urls.get("Docs")
        or insights.homepage_url
        or insights.docs_url
    )
    insights.changelog_url = str(
        urls.get("Changelog") or urls.get("Changes") or urls.get("Release Notes") or ""
    )
    insights.repository_url = str(
        urls.get("Source") or urls.get("Repository") or urls.get("GitHub") or ""
    )

    notes_chunks: list[str] = []
    if info.get("description"):
        notes_chunks.append(str(info["description"])[:8000])

    # Query GitHub Releases if GitHub repo URL is known
    repo_source = insights.repository_url or insights.homepage_url
    gh_match = re.search(r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", repo_source)
    if gh_match:
        slug = gh_match.group(1).rstrip("/")
        if slug.endswith(".git"):
            slug = slug[:-4]
        try:
            releases = _fetch_json(f"https://api.github.com/repos/{slug}/releases?per_page=5")
            if isinstance(releases, list) and releases:
                target_rel = releases[0]
                if version:
                    for rel in releases:
                        tag = str(rel.get("tag_name", "")).lstrip("v")
                        if tag == version:
                            target_rel = rel
                            break
                insights.release_url = str(target_rel.get("html_url") or "")
                if target_rel.get("body"):
                    notes_chunks.insert(0, str(target_rel["body"]))
        except (urllib.error.URLError, OSError, ValueError):
            pass

    if notes_chunks:
        parsed = parse_release_notes_text(
            package,
            "\n".join(notes_chunks),
            version=version,
            project_usages=project_usages,
        )
        insights.breaking_notes = parsed.breaking_notes[:15]
        insights.deprecation_notes = parsed.deprecation_notes[:15]
        insights.new_api_notes = parsed.new_api_notes[:15]
        insights.migration_notes = parsed.migration_notes[:15]
        insights.matched_project_usages = parsed.matched_project_usages

    return insights


def enrich_api_changes_with_docs(
    api_changes: list[ApiChange],
    offline: bool = False,
) -> dict[str, ChangelogInsights]:
    """Attach documentation URLs to ApiChanges and return per-package ChangelogInsights."""
    by_pkg: dict[str, ChangelogInsights] = {}
    for change in api_changes:
        if change.package not in by_pkg:
            by_pkg[change.package] = lookup_package_documentation(
                change.package, version=change.new_version or "", offline=offline
            )
        ins = by_pkg[change.package]
        if not change.doc_url:
            change.doc_url = ins.changelog_url or ins.release_url or ins.docs_url
    return by_pkg
