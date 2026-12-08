"""Intelligent vulnerability scanner (OSV, GitHub Advisory DB, PyPI security metadata)."""

from __future__ import annotations

import importlib.metadata as importlib_metadata
import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .manifest import STATE_DIR_NAME, normalize_package_name
from .models import DependencySpec, VulnerabilityFinding
from .plugins import DEFAULT_REGISTRY

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
PYPI_JSON_URL = "https://pypi.org/pypi/{package}/json"
GHSA_API_URL = "https://api.github.com/advisories"

ECOSYSTEM_TO_OSV = {
    "pypi": "PyPI",
    "npm": "npm",
    "maven": "Maven",
    "gradle": "Maven",
    "cargo": "crates.io",
    "crates.io": "crates.io",
    "go": "Go",
    "nuget": "NuGet",
}

# Built-in offline fallback advisories for common vulnerable versions & testing
OFFLINE_ADVISORIES: dict[str, list[dict[str, Any]]] = {
    "urllib3": [
        {
            "id": "GHSA-34jh-p97f-mpxf",
            "lt": "1.26.19",
            "severity": "MEDIUM",
            "cvss": 4.4,
            "summary": "Proxy-Authorization header not stripped on cross-origin redirects in urllib3.",
            "fixed": ["1.26.19", "2.2.2"],
        }
    ],
    "requests": [
        {
            "id": "GHSA-9wx4-h78v-vm56",
            "lt": "2.32.0",
            "severity": "MEDIUM",
            "cvss": 5.6,
            "summary": "Session verify=False ignored or .netrc credentials leaked in older requests releases.",
            "fixed": ["2.32.2"],
        }
    ],
    "pyyaml": [
        {
            "id": "CVE-2020-14343",
            "lt": "5.4",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "summary": "Arbitrary code execution in yaml.load/FullLoader in PyYAML < 5.4.",
            "fixed": ["5.4"],
        }
    ],
    "pillow": [
        {
            "id": "CVE-2023-50447",
            "lt": "10.2.0",
            "severity": "HIGH",
            "cvss": 8.1,
            "summary": "Arbitrary code execution via PIL.ImageMath.eval in Pillow < 10.2.0.",
            "fixed": ["10.2.0"],
        }
    ],
    "jinja2": [
        {
            "id": "GHSA-h75v-3vvj-5mfj",
            "lt": "3.1.4",
            "severity": "MEDIUM",
            "cvss": 6.1,
            "summary": "HTML attribute injection / XSS in xmlattr filter in Jinja2 < 3.1.4.",
            "fixed": ["3.1.4"],
        }
    ],
    "django": [
        {
            "id": "CVE-2024-45230",
            "lt": "4.2.16",
            "severity": "HIGH",
            "cvss": 7.5,
            "summary": "Potential denial-of-service in urlize/urlizetrunc template filters.",
            "fixed": ["4.2.16", "5.0.9", "5.1.1"],
        }
    ],
}


def _ver_tuple(v: str) -> tuple[int, ...]:
    nums: list[int] = []
    for part in v.split("."):
        m = re.match(r"^(\d+)", part)
        if m:
            nums.append(int(m.group(1)))
        else:
            break
    return tuple(nums)


def _version_lt(a: str, b: str) -> bool:
    ta, tb = _ver_tuple(a), _ver_tuple(b)
    if not ta or not tb:
        return False
    return ta < tb


def _http_json(
    url: str,
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 6.0,
) -> Any:
    hdrs = {
        "User-Agent": "DependencyImpact/1.0",
        "Accept": "application/json",
    }
    if headers:
        hdrs.update(headers)
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _extract_osv_severity(vuln: dict[str, Any]) -> tuple[str, float | None]:
    db_sev = vuln.get("database_specific", {}).get("severity")
    cvss_score: float | None = None
    for sev in vuln.get("severity", []) or []:
        score_str = str(sev.get("score", ""))
        # If numeric CVSS string
        try:
            cvss_score = float(score_str)
        except ValueError:
            pass
    if isinstance(db_sev, str) and db_sev.upper() in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        return db_sev.upper(), cvss_score
    if cvss_score is not None:
        if cvss_score >= 9.0:
            return "CRITICAL", cvss_score
        if cvss_score >= 7.0:
            return "HIGH", cvss_score
        if cvss_score >= 4.0:
            return "MEDIUM", cvss_score
        return "LOW", cvss_score
    # Check MAL-* prefix for OSV malicious packages
    vid = str(vuln.get("id", ""))
    if vid.startswith("MAL-"):
        return "CRITICAL", 9.8
    return "MEDIUM", None


def _extract_osv_fixed(vuln: dict[str, Any]) -> list[str]:
    fixed: list[str] = []
    for aff in vuln.get("affected", []) or []:
        for rng in aff.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if "fixed" in ev and ev["fixed"] not in fixed:
                    fixed.append(str(ev["fixed"]))
    return fixed


def query_osv(
    package: str,
    version: str = "",
    ecosystem: str = "PyPI",
    timeout: float = 6.0,
) -> list[VulnerabilityFinding]:
    """Query the live OSV.dev API for vulnerabilities affecting `package` at `version`."""
    osv_eco = ECOSYSTEM_TO_OSV.get(ecosystem.lower(), ecosystem)
    payload: dict[str, Any] = {"package": {"name": package, "ecosystem": osv_eco}}
    if version:
        payload["version"] = version

    data = _http_json(OSV_QUERY_URL, payload=payload, timeout=timeout)
    findings: list[VulnerabilityFinding] = []
    for vuln in data.get("vulns", []) or []:
        vid = str(vuln.get("id", "OSV-UNKNOWN"))
        sev, cvss = _extract_osv_severity(vuln)
        refs = [str(r.get("url", "")) for r in vuln.get("references", []) or [] if r.get("url")]
        findings.append(
            VulnerabilityFinding(
                advisory_id=vid,
                package=package,
                installed_version=version,
                severity=sev,
                cvss_score=cvss,
                summary=str(vuln.get("summary") or vuln.get("details") or "")[:300],
                fixed_versions=_extract_osv_fixed(vuln),
                source="OSV",
                references=refs[:5],
                is_malicious=vid.startswith("MAL-") or "malicious" in str(vuln.get("summary", "")).lower(),
            )
        )
    return findings


def query_pypi_vulnerabilities(
    package: str, version: str = "", timeout: float = 6.0
) -> list[VulnerabilityFinding]:
    """Query PyPI JSON API `vulnerabilities` metadata for `package`."""
    url = PYPI_JSON_URL.format(package=package)
    data = _http_json(url, timeout=timeout)
    findings: list[VulnerabilityFinding] = []

    for vuln in data.get("vulnerabilities", []) or []:
        vid = str(vuln.get("id", "PYPI-UNKNOWN"))
        fixed = [str(f) for f in vuln.get("fixed_in", []) or []]
        findings.append(
            VulnerabilityFinding(
                advisory_id=vid,
                package=package,
                installed_version=version,
                severity="HIGH",
                summary=str(vuln.get("summary") or vuln.get("details") or "")[:300],
                fixed_versions=fixed,
                source="PyPI",
                references=[str(vuln["link"])] if vuln.get("link") else [],
            )
        )

    # Also check if installed version is yanked on PyPI
    if version:
        releases = data.get("releases", {})
        if version in releases and releases[version]:
            if all(bool(item.get("yanked")) for item in releases[version]):
                reason = releases[version][0].get("yanked_reason") or "Release yanked on PyPI"
                findings.append(
                    VulnerabilityFinding(
                        advisory_id=f"YANKED-{package}-{version}",
                        package=package,
                        installed_version=version,
                        severity="HIGH",
                        summary=f"Version {version} was yanked on PyPI: {reason}",
                        source="PyPI",
                    )
                )
    return findings


def query_github_advisories(
    package: str, ecosystem: str = "pip", timeout: float = 6.0
) -> list[VulnerabilityFinding]:
    """Query GitHub Advisory Database REST API for `package`."""
    gh_eco = {"pypi": "pip", "npm": "npm", "maven": "maven", "cargo": "rust", "go": "go", "nuget": "nuget"}.get(
        ecosystem.lower(), "pip"
    )
    url = f"{GHSA_API_URL}?ecosystem={gh_eco}&affects={package}&per_page=10"
    headers = {}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = _http_json(url, headers=headers, timeout=timeout)
    findings: list[VulnerabilityFinding] = []
    if not isinstance(data, list):
        return findings
    for item in data:
        ghsa_id = str(item.get("ghsa_id", "GHSA-UNKNOWN"))
        sev = str(item.get("severity", "medium")).upper()
        cvss = None
        if isinstance(item.get("cvss"), dict) and item["cvss"].get("score") is not None:
            try:
                cvss = float(item["cvss"]["score"])
            except (ValueError, TypeError):
                pass
        fixed: list[str] = []
        for v in item.get("vulnerabilities", []) or []:
            fpv = v.get("first_patched_version")
            if fpv and fpv not in fixed:
                fixed.append(str(fpv))
        findings.append(
            VulnerabilityFinding(
                advisory_id=ghsa_id,
                package=package,
                installed_version="",
                severity=sev,
                cvss_score=cvss,
                summary=str(item.get("summary") or "")[:300],
                fixed_versions=fixed,
                source="GitHub Advisory Database",
                references=[str(item["html_url"])] if item.get("html_url") else [],
            )
        )
    return findings


def query_offline_advisories(package: str, version: str) -> list[VulnerabilityFinding]:
    """Check built-in offline advisory dataset when offline or as fallback."""
    norm = normalize_package_name(package)
    entries = OFFLINE_ADVISORIES.get(norm, [])
    findings: list[VulnerabilityFinding] = []
    for entry in entries:
        if not version or _version_lt(version, entry["lt"]):
            findings.append(
                VulnerabilityFinding(
                    advisory_id=entry["id"],
                    package=package,
                    installed_version=version,
                    severity=entry["severity"],
                    cvss_score=entry.get("cvss"),
                    summary=entry["summary"],
                    fixed_versions=list(entry.get("fixed", [])),
                    source="Offline Advisory Cache",
                )
            )
    return findings


def collect_transitive_dependencies(
    direct_deps: dict[str, DependencySpec]
) -> dict[str, tuple[str, str]]:
    """Inspect installed environment metadata to map transitive deps -> parent package."""
    transitive: dict[str, tuple[str, str]] = {}  # norm_name -> (version, via_parent)
    visited = set(direct_deps.keys())
    queue: list[tuple[str, str]] = [(d.name, d.name) for d in direct_deps.values()]

    while queue:
        pkg_name, root_parent = queue.pop(0)
        try:
            dist = importlib_metadata.distribution(pkg_name)
        except importlib_metadata.PackageNotFoundError:
            continue
        for req_str in dist.requires or []:
            # Skip extras-only markers unless simple
            if "extra ==" in req_str:
                continue
            dep_name = re.split(r"[ ;<>=!~\[@]", req_str.strip(), maxsplit=1)[0]
            if not dep_name:
                continue
            norm = normalize_package_name(dep_name)
            if norm in visited:
                continue
            visited.add(norm)
            try:
                dep_dist = importlib_metadata.distribution(dep_name)
                dep_ver = dep_dist.version
            except importlib_metadata.PackageNotFoundError:
                dep_ver = ""
            transitive[norm] = (dep_ver, root_parent)
            queue.append((dep_name, root_parent))
    return transitive


def scan_vulnerabilities(
    deps: dict[str, DependencySpec],
    project_root: Path | None = None,
    offline: bool = False,
    include_transitive: bool = True,
    use_github_advisories: bool = False,
) -> list[VulnerabilityFinding]:
    """Scan direct and transitive dependencies for CVEs, advisories, and malicious packages."""
    findings: list[VulnerabilityFinding] = []
    seen: set[tuple[str, str]] = set()

    cache_file = (
        project_root / STATE_DIR_NAME / "cache" / "vuln_cache.json"
        if project_root
        else None
    )
    cache: dict[str, list[dict[str, Any]]] = {}
    if cache_file and cache_file.is_file():
        try:
            cache = json.loads(cache_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            cache = {}

    targets: list[tuple[str, str, str, bool, str | None]] = []
    for spec in deps.values():
        targets.append(
            (spec.name, spec.pinned_version, spec.ecosystem, False, None)
        )

    if include_transitive:
        trans = collect_transitive_dependencies(deps)
        for norm, (ver, via) in trans.items():
            targets.append((norm, ver, "pypi", True, via))

    for pkg, ver, eco, is_trans, via in targets:
        cache_key = f"{eco}:{normalize_package_name(pkg)}:{ver}"
        pkg_findings: list[VulnerabilityFinding] = []

        if offline:
            if cache_key in cache:
                pkg_findings.extend(
                    VulnerabilityFinding(**item) for item in cache[cache_key]
                )
            else:
                pkg_findings.extend(query_offline_advisories(pkg, ver))
        else:
            queried_online = False
            try:
                pkg_findings.extend(query_osv(pkg, ver, ecosystem=eco))
                queried_online = True
            except (urllib.error.URLError, OSError, ValueError):
                pass

            if eco.lower() == "pypi":
                try:
                    pypi_vulns = query_pypi_vulnerabilities(pkg, ver)
                    # Only include PyPI vulns if version is not already fixed or matches
                    for pv in pypi_vulns:
                        if ver and pv.fixed_versions and all(
                            not _version_lt(ver, fv) for fv in pv.fixed_versions
                        ):
                            continue
                        pkg_findings.append(pv)
                    queried_online = True
                except (urllib.error.URLError, OSError, ValueError):
                    pass

            if use_github_advisories:
                try:
                    pkg_findings.extend(query_github_advisories(pkg, ecosystem=eco))
                    queried_online = True
                except (urllib.error.URLError, OSError, ValueError):
                    pass

            if not queried_online:
                if cache_key in cache:
                    pkg_findings.extend(
                        VulnerabilityFinding(**item) for item in cache[cache_key]
                    )
                else:
                    pkg_findings.extend(query_offline_advisories(pkg, ver))
            elif cache_file:
                cache[cache_key] = [f.to_dict() for f in pkg_findings]

        # Also query registered vulnerability DB plugins
        for db in DEFAULT_REGISTRY.vulnerability_dbs.values():
            try:
                pkg_findings.extend(db.query(pkg, ver, eco))
            except Exception:
                continue

        for f in pkg_findings:
            f.is_transitive = is_trans
            f.via_package = via
            key = (normalize_package_name(f.package), f.advisory_id)
            if key not in seen:
                seen.add(key)
                findings.append(f)

    if cache_file and not offline:
        try:
            cache_file.parent.mkdir(parents=True, exist_ok=True)
            cache_file.write_text(json.dumps(cache, indent=2), encoding="utf-8")
        except OSError:
            pass

    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: (sev_order.get(f.severity.upper(), 9), f.package, f.advisory_id))
    return findings
