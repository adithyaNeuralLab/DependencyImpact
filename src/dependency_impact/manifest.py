"""Manifest parsing, version comparison, and dependency change detection."""

from __future__ import annotations

import importlib.metadata as importlib_metadata
import json
import re
import subprocess
try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
    import tomli as tomllib
from pathlib import Path
from typing import Iterable

from .models import ChangeType, DependencyChange, DependencySpec

STATE_DIR_NAME = ".dependency_impact"
STATE_FILE_NAME = "state.json"

# Common PyPI package -> Python top-level import name mappings
COMMON_IMPORT_MAP: dict[str, list[str]] = {
    "beautifulsoup4": ["bs4"],
    "pillow": ["PIL"],
    "pyyaml": ["yaml"],
    "scikit-learn": ["sklearn"],
    "python-dateutil": ["dateutil"],
    "opencv-python": ["cv2"],
    "opencv-python-headless": ["cv2"],
    "pyjwt": ["jwt"],
    "python-dotenv": ["dotenv"],
    "msgpack-python": ["msgpack"],
    "attrs": ["attr", "attrs"],
    "protobuf": ["google.protobuf"],
    "google-cloud-storage": ["google.cloud.storage"],
    "typing-extensions": ["typing_extensions"],
    "pydantic-settings": ["pydantic_settings"],
    "sqlalchemy": ["sqlalchemy"],
    "fastapi": ["fastapi"],
    "django": ["django"],
    "flask": ["flask"],
    "requests": ["requests"],
    "urllib3": ["urllib3"],
    "numpy": ["numpy"],
    "pandas": ["pandas"],
    "pytest": ["pytest"],
    "setuptools": ["setuptools", "pkg_resources"],
}

MANIFEST_FILENAMES = (
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
    "requirements_dev.txt",
    "dev-requirements.txt",
    "Pipfile.lock",
    "poetry.lock",
    "uv.lock",
)

_REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(.*?)\s*$"
)
_VERSION_PIN_RE = re.compile(r"(?:===?|~=|>=|<=|>|<)\s*([0-9]+(?:\.[0-9]+)*(?:[a-zA-Z0-9._+-]*)?)")


def normalize_package_name(name: str) -> str:
    """Normalize a PyPI package name according to PEP 503."""
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def resolve_import_names(package_name: str) -> list[str]:
    """Return likely Python import module names for a PyPI distribution name."""
    norm = normalize_package_name(package_name)
    candidates: list[str] = []

    if norm in COMMON_IMPORT_MAP:
        candidates.extend(COMMON_IMPORT_MAP[norm])

    # Check installed distribution metadata top_level.txt if present
    try:
        dist = importlib_metadata.distribution(package_name)
        top_level = dist.read_text("top_level.txt")
        if top_level:
            for line in top_level.splitlines():
                cleaned = line.strip()
                if cleaned and cleaned not in candidates:
                    candidates.append(cleaned)
    except importlib_metadata.PackageNotFoundError:
        pass
    except OSError:
        pass

    # Fallback heuristic: replace '-' with '_'
    underscore_name = norm.replace("-", "_")
    if underscore_name not in candidates:
        candidates.append(underscore_name)
    if package_name not in candidates and "." not in package_name:
        candidates.append(package_name)

    return candidates


def extract_version_number(spec: str) -> str:
    """Extract the leading version number from a version specifier string."""
    if not spec:
        return ""
    cleaned = spec.strip().lstrip("^~=")
    match = _VERSION_PIN_RE.search(spec)
    if match:
        return match.group(1)
    # Bare version like "1.2.3" or "^2.0.0"
    bare = re.match(r"^([0-9]+(?:\.[0-9]+)*(?:[a-zA-Z0-9._+-]*)?)", cleaned)
    return bare.group(1) if bare else ""


def parse_requirement_line(line: str, source: str = "") -> DependencySpec | None:
    """Parse a single PEP 508 requirement string into a DependencySpec."""
    stripped = line.split("#", 1)[0].strip()
    if not stripped:
        return None
    if stripped.startswith(("-", "--", "git+", "http://", "https://", "file:", ".")):
        return None
    # Strip environment markers
    req_part = stripped.split(";", 1)[0].strip()
    # Handle URL PEP 508 "pkg @ https://..."
    if " @ " in req_part:
        name_part, url_part = req_part.split(" @ ", 1)
        name = name_part.split("[", 1)[0].strip()
        return DependencySpec(
            name=name,
            normalized_name=normalize_package_name(name),
            version_spec=f"@ {url_part.strip()}",
            pinned_version="",
            source=source,
        )

    match = _REQ_LINE_RE.match(req_part)
    if not match:
        return None
    name, spec = match.group(1), match.group(2).strip()
    return DependencySpec(
        name=name,
        normalized_name=normalize_package_name(name),
        version_spec=spec,
        pinned_version=extract_version_number(spec),
        source=source,
    )


def parse_requirements_text(content: str, source: str = "requirements.txt") -> dict[str, DependencySpec]:
    """Parse requirements.txt content into a mapping of normalized_name -> DependencySpec."""
    deps: dict[str, DependencySpec] = {}
    for line in content.splitlines():
        spec = parse_requirement_line(line, source=source)
        if spec:
            deps[spec.normalized_name] = spec
    return deps


def parse_pyproject_text(content: str, source: str = "pyproject.toml") -> dict[str, DependencySpec]:
    """Parse pyproject.toml content for PEP 621 and Poetry dependencies."""
    deps: dict[str, DependencySpec] = {}
    data = tomllib.loads(content)

    # PEP 621 [project]
    project = data.get("project", {})
    for req in project.get("dependencies", []) or []:
        if isinstance(req, str):
            spec = parse_requirement_line(req, source=source)
            if spec:
                deps[spec.normalized_name] = spec

    opt_deps = project.get("optional-dependencies", {}) or {}
    if isinstance(opt_deps, dict):
        for group_reqs in opt_deps.values():
            if isinstance(group_reqs, list):
                for req in group_reqs:
                    if isinstance(req, str):
                        spec = parse_requirement_line(req, source=source)
                        if spec:
                            deps.setdefault(spec.normalized_name, spec)

    # Poetry [tool.poetry.dependencies]
    poetry = data.get("tool", {}).get("poetry", {})
    for section in ("dependencies", "dev-dependencies"):
        pdeps = poetry.get(section, {})
        if isinstance(pdeps, dict):
            for name, val in pdeps.items():
                if name.lower() == "python":
                    continue
                if isinstance(val, str):
                    ver_spec = val
                elif isinstance(val, dict):
                    ver_spec = str(val.get("version", ""))
                else:
                    ver_spec = ""
                norm = normalize_package_name(name)
                deps.setdefault(
                    norm,
                    DependencySpec(
                        name=name,
                        normalized_name=norm,
                        version_spec=ver_spec,
                        pinned_version=extract_version_number(ver_spec),
                        source=source,
                    ),
                )

    return deps


def parse_poetry_lock_text(content: str, source: str = "poetry.lock") -> dict[str, DependencySpec]:
    """Parse poetry.lock content."""
    deps: dict[str, DependencySpec] = {}
    data = tomllib.loads(content)
    for pkg in data.get("package", []) or []:
        name = pkg.get("name")
        version = pkg.get("version", "")
        if name:
            norm = normalize_package_name(name)
            deps[norm] = DependencySpec(
                name=name,
                normalized_name=norm,
                version_spec=f"=={version}" if version else "",
                pinned_version=str(version),
                source=source,
            )
    return deps


def parse_uv_lock_text(content: str, source: str = "uv.lock") -> dict[str, DependencySpec]:
    """Parse uv.lock content."""
    deps: dict[str, DependencySpec] = {}
    data = tomllib.loads(content)
    for pkg in data.get("package", []) or []:
        name = pkg.get("name")
        version = pkg.get("version", "")
        if name:
            norm = normalize_package_name(name)
            deps[norm] = DependencySpec(
                name=name,
                normalized_name=norm,
                version_spec=f"=={version}" if version else "",
                pinned_version=str(version),
                source=source,
            )
    return deps


def parse_pipfile_lock_text(content: str, source: str = "Pipfile.lock") -> dict[str, DependencySpec]:
    """Parse Pipfile.lock JSON content."""
    deps: dict[str, DependencySpec] = {}
    data = json.loads(content)
    for section in ("default", "develop"):
        entries = data.get(section, {})
        if isinstance(entries, dict):
            for name, meta in entries.items():
                ver = meta.get("version", "") if isinstance(meta, dict) else ""
                norm = normalize_package_name(name)
                deps[norm] = DependencySpec(
                    name=name,
                    normalized_name=norm,
                    version_spec=ver,
                    pinned_version=extract_version_number(ver),
                    source=source,
                )
    return deps


def parse_manifest_content(filename: str, content: str) -> dict[str, DependencySpec]:
    """Dispatch manifest parsing based on filename."""
    lower = Path(filename).name.lower()
    if lower == "pyproject.toml":
        return parse_pyproject_text(content, source=filename)
    if lower == "poetry.lock":
        return parse_poetry_lock_text(content, source=filename)
    if lower == "uv.lock":
        return parse_uv_lock_text(content, source=filename)
    if lower == "pipfile.lock":
        return parse_pipfile_lock_text(content, source=filename)
    if lower.endswith(".json"):
        data = json.loads(content)
        if isinstance(data, dict):
            deps: dict[str, DependencySpec] = {}
            for k, v in data.items():
                norm = normalize_package_name(k)
                ver = str(v) if not isinstance(v, dict) else str(v.get("version", ""))
                deps[norm] = DependencySpec(
                    name=k,
                    normalized_name=norm,
                    version_spec=ver,
                    pinned_version=extract_version_number(ver) or ver,
                    source=filename,
                )
            return deps
    return parse_requirements_text(content, source=filename)


def discover_manifests(project_root: Path) -> list[Path]:
    """Find dependency manifest files in the project root."""
    found: list[Path] = []
    for fname in MANIFEST_FILENAMES:
        candidate = project_root / fname
        if candidate.is_file():
            found.append(candidate)
    # Also include any requirements/*.txt
    req_dir = project_root / "requirements"
    if req_dir.is_dir():
        for p in sorted(req_dir.glob("*.txt")):
            found.append(p)
    return found


def parse_project_manifests(
    project_root: Path, manifest_paths: Iterable[Path] | None = None
) -> dict[str, DependencySpec]:
    """Parse all discovered or specified manifests in a project."""
    paths = list(manifest_paths) if manifest_paths else discover_manifests(project_root)
    merged: dict[str, DependencySpec] = {}
    # Prefer lockfiles' exact versions when overlapping with pyproject/requirements
    lock_names = {"poetry.lock", "uv.lock", "pipfile.lock"}
    ordered = sorted(paths, key=lambda p: (1 if p.name.lower() in lock_names else 0, p.name))
    for path in ordered:
        try:
            content = path.read_text(encoding="utf-8")
            parsed = parse_manifest_content(str(path.relative_to(project_root)) if path.is_relative_to(project_root) else str(path), content)
            for norm, spec in parsed.items():
                if norm not in merged or path.name.lower() in lock_names or (not merged[norm].pinned_version and spec.pinned_version):
                    merged[norm] = spec
        except (OSError, ValueError, tomllib.TOMLDecodeError, json.JSONDecodeError):
            continue
    return merged


def _parse_version_tuple(version_str: str) -> tuple[int, ...]:
    """Extract numeric version tuple for semver comparison."""
    parts: list[int] = []
    for piece in version_str.split("."):
        digits = re.match(r"^(\d+)", piece)
        if digits:
            parts.append(int(digits.group(1)))
        else:
            break
    return tuple(parts)


def classify_version_change(old_version: str | None, new_version: str | None) -> ChangeType:
    """Classify the change between two version strings."""
    if not old_version and new_version:
        return ChangeType.ADDED
    if old_version and not new_version:
        return ChangeType.REMOVED
    if not old_version or not new_version:
        return ChangeType.UNKNOWN

    old_t = _parse_version_tuple(old_version)
    new_t = _parse_version_tuple(new_version)
    if not old_t or not new_t:
        return ChangeType.UPDATED if old_version != new_version else ChangeType.UNKNOWN

    # Pad to 3 components
    old_padded = old_t + (0,) * max(0, 3 - len(old_t))
    new_padded = new_t + (0,) * max(0, 3 - len(new_t))

    if new_padded[0] != old_padded[0]:
        return ChangeType.MAJOR
    if new_padded[1] != old_padded[1]:
        # In 0.x.y semver, minor bump is effectively breaking/major
        if new_padded[0] == 0:
            return ChangeType.MAJOR
        return ChangeType.MINOR
    if new_padded[2] != old_padded[2]:
        return ChangeType.PATCH
    return ChangeType.UPDATED if old_version != new_version else ChangeType.UNKNOWN


def diff_dependencies(
    old_deps: dict[str, DependencySpec],
    new_deps: dict[str, DependencySpec],
) -> list[DependencyChange]:
    """Compute dependency changes between two dependency maps."""
    changes: list[DependencyChange] = []
    all_keys = sorted(set(old_deps) | set(new_deps))

    for key in all_keys:
        old_spec = old_deps.get(key)
        new_spec = new_deps.get(key)

        if old_spec is None and new_spec is not None:
            ver = new_spec.pinned_version or new_spec.version_spec
            changes.append(
                DependencyChange(
                    package=new_spec.name,
                    old_version=None,
                    new_version=ver,
                    change_type=ChangeType.ADDED,
                    source_file=new_spec.source,
                )
            )
        elif old_spec is not None and new_spec is None:
            ver = old_spec.pinned_version or old_spec.version_spec
            changes.append(
                DependencyChange(
                    package=old_spec.name,
                    old_version=ver,
                    new_version=None,
                    change_type=ChangeType.REMOVED,
                    source_file=old_spec.source,
                )
            )
        elif old_spec is not None and new_spec is not None:
            old_v = old_spec.pinned_version or old_spec.version_spec
            new_v = new_spec.pinned_version or new_spec.version_spec
            if old_v != new_v:
                changes.append(
                    DependencyChange(
                        package=new_spec.name or old_spec.name,
                        old_version=old_v,
                        new_version=new_v,
                        change_type=classify_version_change(old_v, new_v),
                        source_file=new_spec.source or old_spec.source,
                    )
                )

    return changes


def get_installed_versions(packages: Iterable[str] | None = None) -> dict[str, DependencySpec]:
    """Inspect currently installed distributions via importlib.metadata."""
    deps: dict[str, DependencySpec] = {}
    target_norms = {normalize_package_name(p) for p in packages} if packages else None

    for dist in importlib_metadata.distributions():
        name = dist.metadata.get("Name") or ""
        if not name:
            continue
        norm = normalize_package_name(name)
        if target_norms is not None and norm not in target_norms:
            continue
        deps[norm] = DependencySpec(
            name=name,
            normalized_name=norm,
            version_spec=f"=={dist.version}",
            pinned_version=dist.version,
            source="environment",
        )
    return deps


def load_saved_state(project_root: Path) -> dict[str, DependencySpec]:
    """Load saved dependency baseline from .dependency_impact/state.json."""
    state_path = project_root / STATE_DIR_NAME / STATE_FILE_NAME
    if not state_path.is_file():
        return {}
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        deps: dict[str, DependencySpec] = {}
        for norm, raw in data.get("dependencies", {}).items():
            deps[norm] = DependencySpec(
                name=raw.get("name", norm),
                normalized_name=norm,
                version_spec=raw.get("version_spec", ""),
                pinned_version=raw.get("pinned_version", ""),
                source=raw.get("source", ""),
            )
        return deps
    except (OSError, json.JSONDecodeError):
        return {}


def save_state(project_root: Path, deps: dict[str, DependencySpec]) -> Path:
    """Persist current dependency baseline to .dependency_impact/state.json."""
    state_dir = project_root / STATE_DIR_NAME
    state_dir.mkdir(parents=True, exist_ok=True)
    state_path = state_dir / STATE_FILE_NAME
    payload = {
        "dependencies": {
            norm: {
                "name": spec.name,
                "version_spec": spec.version_spec,
                "pinned_version": spec.pinned_version,
                "source": spec.source,
            }
            for norm, spec in sorted(deps.items())
        }
    }
    state_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return state_path


def detect_git_dependency_changes(
    project_root: Path, base_ref: str = "HEAD~1"
) -> list[DependencyChange]:
    """Compare working tree manifests against a git revision (e.g., HEAD~1 or HEAD)."""
    manifests = discover_manifests(project_root)
    if not manifests:
        return []

    old_deps: dict[str, DependencySpec] = {}
    new_deps = parse_project_manifests(project_root, manifests)

    for manifest in manifests:
        try:
            rel_path = manifest.relative_to(project_root).as_posix()
        except ValueError:
            continue
        try:
            proc = subprocess.run(
                ["git", "show", f"{base_ref}:{rel_path}"],
                cwd=str(project_root),
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                parsed = parse_manifest_content(rel_path, proc.stdout)
                old_deps.update(parsed)
        except OSError:
            continue

    if not old_deps:
        return []
    return diff_dependencies(old_deps, new_deps)
