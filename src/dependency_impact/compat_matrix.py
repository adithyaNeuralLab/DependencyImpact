"""Python interpreter & cross-environment dependency compatibility matrix."""

from __future__ import annotations

import importlib.metadata as importlib_metadata
import json
import platform
import re
import sys
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any

from .manifest import normalize_package_name
from .models import DependencySpec

DEFAULT_PYTHON_TARGETS = ["3.9", "3.10", "3.11", "3.12", "3.13"]
DEFAULT_PLATFORMS = ["linux", "win32", "darwin"]

# Known framework/runtime combination incompatibilities
KNOWN_COMBINATION_CONFLICTS: list[dict[str, Any]] = [
    {
        "pkg_a": "tensorflow",
        "pkg_b": "numpy",
        "condition": lambda va, vb: _ver_major(va) == 2 and _ver_major(vb) >= 2 and _ver_tuple(va) < (2, 17),
        "reason": "TensorFlow < 2.17 has binary/API incompatibilities with NumPy 2.x.",
    },
    {
        "pkg_a": "pydantic",
        "pkg_b": "fastapi",
        "condition": lambda va, vb: _ver_major(va) >= 2 and _ver_tuple(vb) < (0, 100),
        "reason": "FastAPI < 0.100.0 does not support Pydantic v2.",
    },
    {
        "pkg_a": "sqlalchemy",
        "pkg_b": "alembic",
        "condition": lambda va, vb: _ver_major(va) >= 2 and _ver_tuple(vb) < (1, 9),
        "reason": "Alembic < 1.9 may fail with SQLAlchemy 2.0.",
    },
]


def _ver_tuple(v: str) -> tuple[int, ...]:
    nums: list[int] = []
    for part in v.split("."):
        m = re.match(r"^(\d+)", part)
        if m:
            nums.append(int(m.group(1)))
        else:
            break
    return tuple(nums)


def _ver_major(v: str) -> int:
    t = _ver_tuple(v)
    return t[0] if t else 0


def check_python_specifier(requires_python: str, target_py: str) -> bool:
    """Evaluate PEP 440 Requires-Python specifier against a target Python version like '3.11'."""
    if not requires_python or not requires_python.strip():
        return True
    target = _ver_tuple(target_py)
    if len(target) == 2:
        target = target + (0,)

    for clause in requires_python.split(","):
        clause = clause.strip()
        if not clause:
            continue
        m = re.match(r"^(===?|!=|>=|<=|~=|>(?!=)|<(?!=))\s*([0-9]+(?:\.[0-9]+)*(?:\.\*)?)$", clause)
        if not m:
            continue
        op, raw_ver = m.groups()
        if raw_ver.endswith(".*"):
            prefix = _ver_tuple(raw_ver[:-2])
            matches = target[: len(prefix)] == prefix
            if op in ("==", "===") and not matches:
                return False
            if op == "!=" and matches:
                return False
            continue
        req = _ver_tuple(raw_ver)
        req_pad = req + (0,) * max(0, len(target) - len(req))
        t_pad = target + (0,) * max(0, len(req) - len(target))
        if op == ">=" and not (t_pad >= req_pad):
            return False
        if op == "<=" and not (t_pad <= req_pad):
            return False
        if op == ">" and not (t_pad > req_pad):
            return False
        if op == "<" and not (t_pad < req_pad):
            return False
        if op in ("==", "===") and not (t_pad == req_pad):
            return False
        if op == "!=" and (t_pad == req_pad):
            return False
        if op == "~=":
            upper = (req[0], req[1] + 1, 0) if len(req) >= 2 else (req[0] + 1, 0, 0)
            if not (req_pad <= t_pad < upper):
                return False
    return True


@dataclass
class InterpreterCompatResult:
    package: str
    version: str
    requires_python: str
    current_python_compatible: bool
    compatible_pythons: list[str] = field(default_factory=list)
    dropped_pythons: list[str] = field(default_factory=list)
    supported_platforms: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _fetch_requires_python(package: str, version: str, offline: bool) -> tuple[str, list[str]]:
    req_py = ""
    platforms: list[str] = []
    try:
        dist = importlib_metadata.distribution(package)
        req_py = dist.metadata.get("Requires-Python") or ""
        for clf in dist.metadata.get_all("Classifier") or []:
            if clf.startswith("Operating System :: "):
                platforms.append(clf.split(" :: ")[-1])
    except importlib_metadata.PackageNotFoundError:
        pass

    if not offline and not req_py:
        try:
            req = urllib.request.Request(
                f"https://pypi.org/pypi/{package}/json",
                headers={"User-Agent": "DependencyImpact/1.0"},
            )
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            info = data.get("info", {})
            req_py = info.get("requires_python") or ""
            for clf in info.get("classifiers", []) or []:
                if clf.startswith("Operating System :: "):
                    platforms.append(clf.split(" :: ")[-1])
        except (urllib.error.URLError, OSError, ValueError):
            pass

    return req_py, platforms or ["OS Independent"]


def build_compatibility_matrix(
    deps: dict[str, DependencySpec],
    target_pythons: list[str] | None = None,
    offline: bool = False,
) -> dict[str, Any]:
    """Evaluate Python interpreter, OS, and package-pair compatibility matrix."""
    py_targets = target_pythons or list(DEFAULT_PYTHON_TARGETS)
    current_py = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"

    per_package: list[InterpreterCompatResult] = []
    matrix: dict[str, dict[str, bool]] = {py: {} for py in py_targets}

    for spec in sorted(deps.values(), key=lambda s: s.normalized_name):
        req_py, plats = _fetch_requires_python(spec.name, spec.pinned_version, offline)
        compat_pys = [py for py in py_targets if check_python_specifier(req_py, py)]
        dropped = [py for py in py_targets if py not in compat_pys]
        curr_ok = check_python_specifier(req_py, current_py)
        warnings: list[str] = []
        if not curr_ok:
            warnings.append(
                f"{spec.name} requires Python {req_py}, incompatible with current Python {current_py}."
            )
        if dropped:
            warnings.append(
                f"{spec.name} does not support Python {', '.join(dropped)} (Requires-Python: {req_py or 'unspecified'})."
            )
        for py in py_targets:
            matrix[py][spec.name] = py in compat_pys

        per_package.append(
            InterpreterCompatResult(
                package=spec.name,
                version=spec.pinned_version,
                requires_python=req_py,
                current_python_compatible=curr_ok,
                compatible_pythons=compat_pys,
                dropped_pythons=dropped,
                supported_platforms=plats,
                warnings=warnings,
            )
        )

    # Cross-package combination conflicts
    combo_conflicts: list[dict[str, str]] = []
    for rule in KNOWN_COMBINATION_CONFLICTS:
        a = deps.get(normalize_package_name(rule["pkg_a"]))
        b = deps.get(normalize_package_name(rule["pkg_b"]))
        if a and b and a.pinned_version and b.pinned_version:
            if rule["condition"](a.pinned_version, b.pinned_version):
                combo_conflicts.append(
                    {
                        "package_a": f"{a.name}=={a.pinned_version}",
                        "package_b": f"{b.name}=={b.pinned_version}",
                        "reason": rule["reason"],
                    }
                )

    return {
        "environment": {
            "python": current_py,
            "platform": sys.platform,
            "architecture": platform.machine(),
        },
        "target_pythons": py_targets,
        "python_matrix": matrix,
        "packages": [p.to_dict() for p in per_package],
        "combination_conflicts": combo_conflicts,
    }
