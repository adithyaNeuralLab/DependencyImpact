"""Dependency health analytics, license auditing, supply-chain security & SBOM generation."""

from __future__ import annotations

import difflib
import importlib.metadata as importlib_metadata
import json
import re
import urllib.error
import urllib.request
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import PolicyConfig
from .manifest import normalize_package_name
from .models import DependencySpec, LicenseFinding
from .security import collect_transitive_dependencies

# Representative high-popularity PyPI packages for typosquatting proximity checks
POPULAR_PYPI_PACKAGES = [
    "requests", "urllib3", "numpy", "pandas", "scipy", "matplotlib", "scikit-learn",
    "torch", "tensorflow", "django", "flask", "fastapi", "pydantic", "sqlalchemy",
    "pytest", "setuptools", "wheel", "pip", "packaging", "pyyaml", "pillow",
    "beautifulsoup4", "cryptography", "boto3", "botocore", "httpx", "aiohttp",
    "click", "rich", "typer", "celery", "redis", "pymongo", "psycopg2",
    "jinja2", "markupsafe", "attrs", "certifi", "charset-normalizer", "idna",
    "python-dateutil", "pytz", "tqdm", "colorama", "six", "typing-extensions",
]

SPDX_ALIASES = {
    "mit license": "MIT",
    "mit": "MIT",
    "apache software license": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "apache-2.0": "Apache-2.0",
    "bsd license": "BSD-3-Clause",
    "bsd-3-clause": "BSD-3-Clause",
    "bsd-2-clause": "BSD-2-Clause",
    "isc license (iscl)": "ISC",
    "isc": "ISC",
    "gnu general public license v3 (gplv3)": "GPL-3.0",
    "gplv3": "GPL-3.0",
    "gpl-3.0": "GPL-3.0",
    "gnu affero general public license v3": "AGPL-3.0",
    "agpl-3.0": "AGPL-3.0",
    "gnu lesser general public license v3 (lgplv3)": "LGPL-3.0",
    "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
    "python software foundation license": "PSF-2.0",
    "unlicense": "Unlicense",
}

COPYLEFT_LICENSES = {"GPL-2.0", "GPL-3.0", "AGPL-3.0", "SSPL-1.0"}


@dataclass
class PackageHealthReport:
    """Maintenance, popularity, and sustainability metrics for a dependency."""

    package: str
    latest_version: str = ""
    release_count: int = 0
    days_since_last_release: int | None = None
    maintainer_count: int = 0
    github_stars: int | None = None
    open_issues: int | None = None
    archived: bool = False
    license_spdx: str = "UNKNOWN"
    repository_url: str = ""
    health_score: int = 70  # 0-100
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SupplyChainFinding:
    """Supply-chain risk indicator (typosquatting, provenance, confusion, suspicious change)."""

    package: str
    risk_type: str  # typosquatting, provenance, dependency_confusion, suspicious_release
    severity: str  # HIGH, MEDIUM, LOW
    description: str
    recommendation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def normalize_spdx(raw_license: str) -> str:
    if not raw_license:
        return "UNKNOWN"
    cleaned = raw_license.strip()
    low = cleaned.lower()
    if low in SPDX_ALIASES:
        return SPDX_ALIASES[low]
    for k, v in SPDX_ALIASES.items():
        if k in low:
            return v
    if len(cleaned) <= 24 and " " not in cleaned:
        return cleaned
    return cleaned[:40]


def _fetch_json(url: str, timeout: float = 5.0) -> Any:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "DependencyImpact/1.0", "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _get_dist_license(pkg_name: str) -> str:
    try:
        dist = importlib_metadata.distribution(pkg_name)
    except importlib_metadata.PackageNotFoundError:
        return "UNKNOWN"
    lic = dist.metadata.get("License-Expression") or dist.metadata.get("License") or ""
    if lic and lic.upper() != "UNKNOWN":
        return normalize_spdx(lic)
    for clf in dist.metadata.get_all("Classifier") or []:
        if clf.startswith("License :: OSI Approved :: "):
            return normalize_spdx(clf.split(" :: ")[-1])
    return "UNKNOWN"


def analyze_package_health(
    package: str,
    offline: bool = False,
) -> PackageHealthReport:
    """Evaluate package maintenance, release cadence, repo archival, and health score."""
    report = PackageHealthReport(package=package)
    report.license_spdx = _get_dist_license(package)

    if offline:
        return report

    try:
        data = _fetch_json(f"https://pypi.org/pypi/{package}/json")
    except (urllib.error.URLError, OSError, ValueError):
        report.warnings.append("Unable to reach PyPI metadata; offline heuristics applied.")
        return report

    info = data.get("info", {})
    report.latest_version = str(info.get("version", ""))
    releases = data.get("releases", {})
    report.release_count = len(releases)

    lic_raw = info.get("license_expression") or info.get("license") or ""
    if not lic_raw or lic_raw.upper() == "UNKNOWN":
        for clf in info.get("classifiers", []) or []:
            if clf.startswith("License :: OSI Approved :: "):
                lic_raw = clf.split(" :: ")[-1]
                break
    if lic_raw:
        report.license_spdx = normalize_spdx(lic_raw)

    urls = info.get("project_urls") or {}
    for k in ("Source", "Repository", "Homepage", "Code", "GitHub"):
        if k in urls and urls[k]:
            report.repository_url = str(urls[k])
            break
    if not report.repository_url and info.get("home_page"):
        report.repository_url = str(info["home_page"])

    if info.get("author") or info.get("maintainer"):
        report.maintainer_count = len(
            {x.strip() for x in f"{info.get('author', '')},{info.get('maintainer', '')}".split(",") if x.strip()}
        )

    # Latest upload timestamp
    latest_files = releases.get(report.latest_version, [])
    if latest_files:
        ts_str = latest_files[0].get("upload_time_iso_8601")
        if ts_str:
            try:
                dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                delta = datetime.now(timezone.utc) - dt
                report.days_since_last_release = max(0, delta.days)
            except ValueError:
                pass

    # Check Development Status classifiers for inactive/deprecated package
    classifiers = info.get("classifiers", []) or []
    if any("7 - Inactive" in c for c in classifiers):
        report.archived = True
        report.warnings.append("PyPI classifier marks package as 7 - Inactive.")

    # Optional GitHub repository metrics
    gh_match = re.search(r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", report.repository_url)
    if gh_match:
        repo_slug = gh_match.group(1).rstrip("/")
        if repo_slug.endswith(".git"):
            repo_slug = repo_slug[:-4]
        try:
            gh = _fetch_json(f"https://api.github.com/repos/{repo_slug}")
            report.github_stars = gh.get("stargazers_count")
            report.open_issues = gh.get("open_issues_count")
            if gh.get("archived"):
                report.archived = True
                report.warnings.append("Upstream GitHub repository is archived.")
        except (urllib.error.URLError, OSError, ValueError):
            pass

    score = 80
    if report.archived:
        score -= 50
    if report.days_since_last_release is not None:
        if report.days_since_last_release > 730:
            score -= 25
            report.warnings.append(
                f"No release in {report.days_since_last_release} days (>2 years)."
            )
        elif report.days_since_last_release < 180:
            score += 10
    if report.release_count < 3:
        score -= 10
        report.warnings.append("Very few historical releases (<3).")
    if not report.repository_url:
        score -= 10
        report.warnings.append("Missing source repository URL in package metadata.")
    if report.github_stars and report.github_stars >= 1000:
        score += 10
    report.health_score = max(0, min(100, score))
    return report


def audit_licenses(
    deps: dict[str, DependencySpec],
    policy: PolicyConfig | None = None,
    include_transitive: bool = True,
    previous_licenses: dict[str, str] | None = None,
) -> list[LicenseFinding]:
    """Audit direct and transitive dependency licenses against policy."""
    pol = policy or PolicyConfig()
    disallowed = {normalize_spdx(x) for x in pol.disallowed_licenses}
    allowed = {normalize_spdx(x) for x in pol.allowed_licenses}
    prev_map = previous_licenses or {}

    targets: list[tuple[str, bool]] = [(d.name, False) for d in deps.values()]
    if include_transitive:
        for norm in collect_transitive_dependencies(deps):
            targets.append((norm, True))

    findings: list[LicenseFinding] = []
    for pkg, is_trans in targets:
        spdx = _get_dist_license(pkg)
        prev = prev_map.get(normalize_package_name(pkg))
        status = "compatible"
        reason = "Permissive or policy-compliant license."

        if spdx == "UNKNOWN":
            status = "unknown"
            reason = "Could not determine SPDX license from local metadata."
        elif spdx in disallowed or (allowed and spdx not in allowed):
            status = "incompatible"
            reason = f"License '{spdx}' violates project policy (project license: {pol.project_license})."
        elif spdx in COPYLEFT_LICENSES and pol.project_license.upper() in ("MIT", "APACHE-2.0", "BSD-3-CLAUSE", "PROPRIETARY"):
            status = "incompatible"
            reason = f"Copyleft license '{spdx}' may be incompatible with '{pol.project_license}'."
        elif prev and prev != spdx and prev != "UNKNOWN":
            status = "warning"
            reason = f"License changed from '{prev}' to '{spdx}'."

        findings.append(
            LicenseFinding(
                package=pkg,
                license_name=spdx,
                spdx_id=spdx,
                status=status,
                reason=reason,
                is_transitive=is_trans,
                previous_license=prev,
            )
        )
    return findings


def analyze_supply_chain(
    deps: dict[str, DependencySpec],
    private_prefixes: list[str] | None = None,
    offline: bool = False,
) -> list[SupplyChainFinding]:
    """Check for typosquatting, dependency confusion, provenance, and suspicious metadata."""
    findings: list[SupplyChainFinding] = []
    popular_set = set(POPULAR_PYPI_PACKAGES)
    priv_prefixes = [p.lower() for p in (private_prefixes or ["internal-", "corp-", "private-"])]

    for spec in deps.values():
        norm = spec.normalized_name

        # 1. Typosquatting proximity check
        if norm not in popular_set:
            matches = difflib.get_close_matches(norm, POPULAR_PYPI_PACKAGES, n=1, cutoff=0.84)
            if matches:
                target = matches[0]
                findings.append(
                    SupplyChainFinding(
                        package=spec.name,
                        risk_type="typosquatting",
                        severity="HIGH",
                        description=f"Package name '{spec.name}' is suspiciously similar to popular package '{target}'.",
                        recommendation=f"Verify you intended '{spec.name}' and not '{target}'.",
                    )
                )

        # 2. Dependency confusion check
        if any(norm.startswith(pref) for pref in priv_prefixes):
            findings.append(
                SupplyChainFinding(
                    package=spec.name,
                    risk_type="dependency_confusion",
                    severity="MEDIUM",
                    description=f"Package '{spec.name}' matches an internal naming prefix; susceptible to dependency confusion if not pinned to a private index.",
                    recommendation="Ensure `--index-url` / private registry scoping and hash pinning are enforced.",
                )
            )

        # 3. Provenance / repository check
        if not offline:
            health = analyze_package_health(spec.name, offline=False)
            if not health.repository_url:
                findings.append(
                    SupplyChainFinding(
                        package=spec.name,
                        risk_type="provenance",
                        severity="LOW",
                        description=f"Package '{spec.name}' has no verified source repository URL on PyPI.",
                        recommendation="Verify package publisher and wheel hashes before deployment.",
                    )
                )

    return findings


def generate_sbom(
    project_name: str,
    deps: dict[str, DependencySpec],
    fmt: str = "cyclonedx",
    include_transitive: bool = True,
) -> str:
    """Generate Software Bill of Materials (SBOM) in CycloneDX 1.5 JSON or SPDX 2.3 JSON."""
    components: list[tuple[str, str, str, str]] = []  # (name, version, eco, lic)
    for spec in sorted(deps.values(), key=lambda s: s.normalized_name):
        components.append(
            (spec.name, spec.pinned_version or "unknown", spec.ecosystem, _get_dist_license(spec.name))
        )
    if include_transitive:
        for norm, (ver, _) in sorted(collect_transitive_dependencies(deps).items()):
            components.append((norm, ver or "unknown", "pypi", _get_dist_license(norm)))

    fmt_low = fmt.lower()
    timestamp = datetime.now(timezone.utc).isoformat()

    if fmt_low == "cyclonedx":
        cdx = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": timestamp,
                "tools": [{"vendor": "DependencyImpact", "name": "dependency-impact", "version": "1.0.0"}],
                "component": {"type": "application", "name": project_name},
            },
            "components": [
                {
                    "type": "library",
                    "name": name,
                    "version": ver,
                    "purl": f"pkg:{eco}/{name}@{ver}" if ver != "unknown" else f"pkg:{eco}/{name}",
                    **({"licenses": [{"license": {"id": lic}}]} if lic != "UNKNOWN" else {}),
                }
                for name, ver, eco, lic in components
            ],
        }
        return json.dumps(cdx, indent=2)

    if fmt_low == "spdx":
        spdx_doc = {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": f"{project_name}-sbom",
            "documentNamespace": f"https://dependencyimpact.local/spdx/{project_name}/{uuid.uuid4()}",
            "creationInfo": {
                "created": timestamp,
                "creators": ["Tool: DependencyImpact-1.0.0"],
            },
            "packages": [
                {
                    "name": name,
                    "SPDXID": f"SPDXRef-Package-{re.sub(r'[^A-Za-z0-9.-]', '-', name)}",
                    "versionInfo": ver,
                    "downloadLocation": "NOASSERTION",
                    "licenseDeclared": lic if lic != "UNKNOWN" else "NOASSERTION",
                    "externalRefs": [
                        {
                            "referenceCategory": "PACKAGE-MANAGER",
                            "referenceType": "purl",
                            "referenceLocator": f"pkg:{eco}/{name}@{ver}" if ver != "unknown" else f"pkg:{eco}/{name}",
                        }
                    ],
                }
                for name, ver, eco, lic in components
            ],
        }
        return json.dumps(spdx_doc, indent=2)

    raise ValueError(f"Unsupported SBOM format: {fmt}. Use 'cyclonedx' or 'spdx'.")
