"""Cross-language dependency manifest and source usage analysis.

Supports:
- JavaScript / TypeScript: package.json, package-lock.json, yarn.lock, pnpm-lock.yaml
- Java / Gradle / Maven: pom.xml, build.gradle, build.gradle.kts
- Rust: Cargo.toml, Cargo.lock
- Go: go.mod, go.sum
- .NET: *.csproj, packages.lock.json
"""

from __future__ import annotations

import json
import re
try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
    import tomli as tomllib
import xml.etree.ElementTree as ET
from pathlib import Path

from .manifest import extract_version_number, normalize_package_name
from .models import DependencySpec, ProjectUsage, UsageKind

IGNORE_CROSS_DIRS = {
    ".git", "node_modules", "target", "bin", "obj", "build", "dist", ".gradle", ".venv", "venv"
}


def parse_package_json(content: str, source: str = "package.json") -> dict[str, DependencySpec]:
    deps: dict[str, DependencySpec] = {}
    data = json.loads(content)
    for section, is_dev in (
        ("dependencies", False),
        ("peerDependencies", False),
        ("optionalDependencies", False),
        ("devDependencies", True),
    ):
        entries = data.get(section, {})
        if isinstance(entries, dict):
            for name, ver in entries.items():
                vstr = str(ver)
                deps[name.lower()] = DependencySpec(
                    name=name,
                    normalized_name=name.lower(),
                    version_spec=vstr,
                    pinned_version=extract_version_number(vstr),
                    source=source,
                    ecosystem="npm",
                    is_dev=is_dev,
                )
    return deps


def parse_package_lock_json(content: str, source: str = "package-lock.json") -> dict[str, DependencySpec]:
    deps: dict[str, DependencySpec] = {}
    data = json.loads(content)
    # npm v2/v3 `packages` map
    packages = data.get("packages", {})
    if isinstance(packages, dict) and packages:
        for path_key, meta in packages.items():
            if not path_key or not isinstance(meta, dict):
                continue
            name = path_key.split("node_modules/")[-1]
            ver = str(meta.get("version", ""))
            if name:
                deps[name.lower()] = DependencySpec(
                    name=name,
                    normalized_name=name.lower(),
                    version_spec=ver,
                    pinned_version=ver,
                    source=source,
                    ecosystem="npm",
                    is_dev=bool(meta.get("dev", False)),
                )
    # npm v1 `dependencies` map
    for name, meta in (data.get("dependencies", {}) or {}).items():
        if isinstance(meta, dict):
            ver = str(meta.get("version", ""))
            deps.setdefault(
                name.lower(),
                DependencySpec(
                    name=name,
                    normalized_name=name.lower(),
                    version_spec=ver,
                    pinned_version=ver,
                    source=source,
                    ecosystem="npm",
                    is_dev=bool(meta.get("dev", False)),
                ),
            )
    return deps


def parse_yarn_lock(content: str, source: str = "yarn.lock") -> dict[str, DependencySpec]:
    deps: dict[str, DependencySpec] = {}
    current_names: list[str] = []
    for line in content.splitlines():
        if not line or line.startswith("#"):
            continue
        if not line.startswith(" ") and line.endswith(":"):
            header = line[:-1].strip().strip('"').strip("'")
            parts = [p.strip().strip('"').strip("'") for p in header.split(",")]
            current_names = []
            for p in parts:
                # handle scoped @scope/pkg@^1.0.0
                idx = p.rfind("@")
                pkg = p[:idx] if idx > 0 else p
                if pkg:
                    current_names.append(pkg)
        elif line.strip().startswith("version"):
            m = re.search(r'version\s+"?([^"\s]+)"?', line)
            if m and current_names:
                ver = m.group(1)
                for pkg in current_names:
                    deps[pkg.lower()] = DependencySpec(
                        name=pkg,
                        normalized_name=pkg.lower(),
                        version_spec=ver,
                        pinned_version=ver,
                        source=source,
                        ecosystem="npm",
                    )
    return deps


def parse_pnpm_lock(content: str, source: str = "pnpm-lock.yaml") -> dict[str, DependencySpec]:
    deps: dict[str, DependencySpec] = {}
    in_deps = False
    is_dev = False
    current_pkg: str | None = None
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped in ("dependencies:", "devDependencies:"):
            in_deps = True
            is_dev = stripped == "devDependencies:"
            current_pkg = None
            continue
        if not line.startswith(" ") and stripped.endswith(":"):
            in_deps = False
            current_pkg = None
        if in_deps:
            if line.startswith("  ") and not line.startswith("    ") and stripped.endswith(":"):
                current_pkg = stripped[:-1].strip("'\"")
            elif current_pkg and stripped.startswith("version:"):
                ver = stripped.split(":", 1)[1].strip().strip("'\"").split("(")[0]
                deps[current_pkg.lower()] = DependencySpec(
                    name=current_pkg,
                    normalized_name=current_pkg.lower(),
                    version_spec=ver,
                    pinned_version=extract_version_number(ver) or ver,
                    source=source,
                    ecosystem="npm",
                    is_dev=is_dev,
                )
            elif ":" in stripped and line.startswith("  ") and not line.startswith("    "):
                k, v = stripped.split(":", 1)
                k = k.strip("'\"")
                v = v.strip().strip("'\"")
                if v:
                    deps[k.lower()] = DependencySpec(
                        name=k,
                        normalized_name=k.lower(),
                        version_spec=v,
                        pinned_version=extract_version_number(v) or v,
                        source=source,
                        ecosystem="npm",
                        is_dev=is_dev,
                    )
    return deps


def parse_pom_xml(content: str, source: str = "pom.xml") -> dict[str, DependencySpec]:
    deps: dict[str, DependencySpec] = {}
    root = ET.fromstring(content)
    # Handle optional XML namespace
    ns_match = re.match(r"\{([^}]+)\}", root.tag)
    ns = f"{{{ns_match.group(1)}}}" if ns_match else ""

    props: dict[str, str] = {}
    props_el = root.find(f"{ns}properties")
    if props_el is not None:
        for child in props_el:
            tag = child.tag.replace(ns, "")
            if child.text:
                props[tag] = child.text.strip()

    for dep_el in root.findall(f".//{ns}dependency"):
        gid = (dep_el.findtext(f"{ns}groupId") or "").strip()
        aid = (dep_el.findtext(f"{ns}artifactId") or "").strip()
        ver = (dep_el.findtext(f"{ns}version") or "").strip()
        scope = (dep_el.findtext(f"{ns}scope") or "").strip().lower()
        if ver.startswith("${") and ver.endswith("}"):
            ver = props.get(ver[2:-1], ver)
        if gid and aid:
            coord = f"{gid}:{aid}"
            deps[coord.lower()] = DependencySpec(
                name=coord,
                normalized_name=coord.lower(),
                version_spec=ver,
                pinned_version=extract_version_number(ver) or ver,
                source=source,
                ecosystem="maven",
                is_dev=(scope == "test"),
            )
    return deps


def parse_gradle(content: str, source: str = "build.gradle") -> dict[str, DependencySpec]:
    deps: dict[str, DependencySpec] = {}
    # Match implementation 'group:artifact:version' or implementation("group:artifact:version")
    pat = re.compile(
        r"""(implementation|api|compileOnly|runtimeOnly|testImplementation|testRuntimeOnly)\s*\(?\s*['"]([^:'"]+):([^:'"]+):([^'"]+)['"]\s*\)?"""
    )
    for m in pat.finditer(content):
        cfg, gid, aid, ver = m.groups()
        coord = f"{gid}:{aid}"
        deps[coord.lower()] = DependencySpec(
            name=coord,
            normalized_name=coord.lower(),
            version_spec=ver,
            pinned_version=extract_version_number(ver) or ver,
            source=source,
            ecosystem="gradle",
            is_dev=cfg.startswith("test"),
        )
    return deps


def parse_cargo_toml(content: str, source: str = "Cargo.toml") -> dict[str, DependencySpec]:
    deps: dict[str, DependencySpec] = {}
    data = tomllib.loads(content)
    for section, is_dev in (("dependencies", False), ("dev-dependencies", True), ("build-dependencies", True)):
        entries = data.get(section, {})
        if isinstance(entries, dict):
            for name, val in entries.items():
                ver = val if isinstance(val, str) else str(val.get("version", "")) if isinstance(val, dict) else ""
                deps[normalize_package_name(name)] = DependencySpec(
                    name=name,
                    normalized_name=normalize_package_name(name),
                    version_spec=ver,
                    pinned_version=extract_version_number(ver),
                    source=source,
                    ecosystem="cargo",
                    is_dev=is_dev,
                )
    return deps


def parse_cargo_lock(content: str, source: str = "Cargo.lock") -> dict[str, DependencySpec]:
    deps: dict[str, DependencySpec] = {}
    data = tomllib.loads(content)
    for pkg in data.get("package", []) or []:
        name = pkg.get("name")
        ver = str(pkg.get("version", ""))
        if name:
            deps[normalize_package_name(name)] = DependencySpec(
                name=name,
                normalized_name=normalize_package_name(name),
                version_spec=ver,
                pinned_version=ver,
                source=source,
                ecosystem="cargo",
            )
    return deps


def parse_go_mod(content: str, source: str = "go.mod") -> dict[str, DependencySpec]:
    deps: dict[str, DependencySpec] = {}
    in_block = False
    for line in content.splitlines():
        stripped = line.split("//", 1)[0].strip()
        if not stripped:
            continue
        if stripped.startswith("require ("):
            in_block = True
            continue
        if in_block and stripped == ")":
            in_block = False
            continue
        if stripped.startswith("require ") or in_block:
            body = stripped[len("require "):].strip() if stripped.startswith("require ") else stripped
            parts = body.split()
            if len(parts) >= 2:
                mod, ver = parts[0], parts[1]
                deps[mod.lower()] = DependencySpec(
                    name=mod,
                    normalized_name=mod.lower(),
                    version_spec=ver,
                    pinned_version=ver.lstrip("v"),
                    source=source,
                    ecosystem="go",
                )
    return deps


def parse_go_sum(content: str, source: str = "go.sum") -> dict[str, DependencySpec]:
    deps: dict[str, DependencySpec] = {}
    for line in content.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2:
            mod, ver = parts[0], parts[1].split("/")[0]
            deps.setdefault(
                mod.lower(),
                DependencySpec(
                    name=mod,
                    normalized_name=mod.lower(),
                    version_spec=ver,
                    pinned_version=ver.lstrip("v"),
                    source=source,
                    ecosystem="go",
                ),
            )
    return deps


def parse_csproj(content: str, source: str = "project.csproj") -> dict[str, DependencySpec]:
    deps: dict[str, DependencySpec] = {}
    root = ET.fromstring(content)
    for ref in root.findall(".//PackageReference"):
        name = ref.attrib.get("Include") or ref.attrib.get("Update")
        ver = ref.attrib.get("Version") or ref.findtext("Version") or ""
        if name:
            deps[name.lower()] = DependencySpec(
                name=name,
                normalized_name=name.lower(),
                version_spec=ver,
                pinned_version=extract_version_number(ver) or ver,
                source=source,
                ecosystem="nuget",
            )
    return deps


def parse_packages_lock_json(content: str, source: str = "packages.lock.json") -> dict[str, DependencySpec]:
    deps: dict[str, DependencySpec] = {}
    data = json.loads(content)
    for _tfm, pkgs in (data.get("dependencies", {}) or {}).items():
        if isinstance(pkgs, dict):
            for name, meta in pkgs.items():
                ver = str(meta.get("resolved", meta.get("requested", ""))) if isinstance(meta, dict) else ""
                deps[name.lower()] = DependencySpec(
                    name=name,
                    normalized_name=name.lower(),
                    version_spec=ver,
                    pinned_version=extract_version_number(ver) or ver,
                    source=source,
                    ecosystem="nuget",
                )
    return deps


def scan_cross_language_manifests(project_root: str | Path) -> dict[str, DependencySpec]:
    """Discover and parse JS/TS, Java/Gradle, Rust, Go, and .NET manifests in `project_root`."""
    root = Path(project_root).resolve()
    merged: dict[str, DependencySpec] = {}

    parsers = {
        "package.json": parse_package_json,
        "package-lock.json": parse_package_lock_json,
        "yarn.lock": parse_yarn_lock,
        "pnpm-lock.yaml": parse_pnpm_lock,
        "pom.xml": parse_pom_xml,
        "build.gradle": parse_gradle,
        "build.gradle.kts": parse_gradle,
        "Cargo.toml": parse_cargo_toml,
        "Cargo.lock": parse_cargo_lock,
        "go.mod": parse_go_mod,
        "go.sum": parse_go_sum,
        "packages.lock.json": parse_packages_lock_json,
    }

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in IGNORE_CROSS_DIRS for part in path.relative_to(root).parts[:-1]):
            continue
        rel = path.relative_to(root).as_posix()
        parser = parsers.get(path.name)
        if parser is None and path.suffix.lower() == ".csproj":
            parser = parse_csproj
        if parser is None:
            continue
        try:
            parsed = parser(path.read_text(encoding="utf-8"), source=rel)
            for k, spec in parsed.items():
                key = f"{spec.ecosystem}:{k}"
                merged.setdefault(key, spec)
        except Exception:
            continue
    return merged


def scan_cross_language_usages(
    project_root: str | Path, target_packages: list[str] | None = None
) -> list[ProjectUsage]:
    """Scan JS/TS, Java, Rust, Go, and C# source files for external dependency imports."""
    root = Path(project_root).resolve()
    usages: list[ProjectUsage] = []
    targets = {t.lower() for t in target_packages} if target_packages else None

    patterns: dict[str, list[re.Pattern[str]]] = {
        ".js": [
            re.compile(r"""import\s+.*?\s+from\s+['"]([^'"]+)['"]"""),
            re.compile(r"""require\(\s*['"]([^'"]+)['"]\s*\)"""),
        ],
        ".ts": [
            re.compile(r"""import\s+.*?\s+from\s+['"]([^'"]+)['"]"""),
            re.compile(r"""require\(\s*['"]([^'"]+)['"]\s*\)"""),
        ],
        ".tsx": [re.compile(r"""import\s+.*?\s+from\s+['"]([^'"]+)['"]""")],
        ".jsx": [re.compile(r"""import\s+.*?\s+from\s+['"]([^'"]+)['"]""")],
        ".java": [re.compile(r"""^\s*import\s+(?:static\s+)?([A-Za-z0-9_.]+)\s*;""", re.MULTILINE)],
        ".kt": [re.compile(r"""^\s*import\s+([A-Za-z0-9_.]+)""", re.MULTILINE)],
        ".rs": [
            re.compile(r"""^\s*use\s+([A-Za-z0-9_]+)(?:::[A-Za-z0-9_{},\s*]+)?\s*;""", re.MULTILINE),
            re.compile(r"""^\s*extern\s+crate\s+([A-Za-z0-9_]+)\s*;""", re.MULTILINE),
        ],
        ".go": [re.compile(r"""^\s*(?:[A-Za-z0-9_.]+\s+)?"([^"]+)"\s*$""", re.MULTILINE)],
        ".cs": [re.compile(r"""^\s*using\s+(?:static\s+)?([A-Za-z0-9_.]+)\s*;""", re.MULTILINE)],
    }

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        ext = path.suffix.lower()
        if ext not in patterns:
            continue
        if any(part in IGNORE_CROSS_DIRS for part in path.relative_to(root).parts[:-1]):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        rel = path.relative_to(root).as_posix()
        lines = text.splitlines()
        for pat in patterns[ext]:
            for match in pat.finditer(text):
                pkg = match.group(1)
                if ext in (".js", ".ts", ".tsx", ".jsx") and pkg.startswith("."):
                    continue
                if targets is not None and not any(t in pkg.lower() for t in targets):
                    continue
                lineno = text[: match.start()].count("\n") + 1
                usages.append(
                    ProjectUsage(
                        file_path=rel,
                        line=lineno,
                        col=0,
                        package=pkg,
                        symbol=pkg,
                        usage_kind=UsageKind.IMPORT,
                        enclosing_function="<module>",
                        snippet=lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else "",
                    )
                )
    return usages
