"""Built-in and custom migration rules for popular Python ecosystems."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from .manifest import STATE_DIR_NAME, normalize_package_name
from .models import ApiChange, ApiChangeKind, Severity


@dataclass
class MigrationRule:
    """Version-conditioned breaking change or deprecation rule."""

    package: str
    symbol: str
    change_kind: ApiChangeKind
    severity: Severity
    description: str
    suggested_fix: str
    min_new_major: int | None = None
    max_old_major: int | None = None
    min_new_version: str | None = None
    replacement: str | None = None
    affected_param: str | None = None


def _parse_ver_nums(ver: str | None) -> tuple[int, ...]:
    if not ver:
        return ()
    nums: list[int] = []
    for part in ver.split("."):
        m = re.match(r"^(\d+)", part)
        if m:
            nums.append(int(m.group(1)))
        else:
            break
    return tuple(nums)


def _rule_applies(rule: MigrationRule, old_ver: str | None, new_ver: str | None) -> bool:
    new_t = _parse_ver_nums(new_ver)
    old_t = _parse_ver_nums(old_ver)

    if rule.min_new_major is not None:
        if not new_t or new_t[0] < rule.min_new_major:
            return False
    if rule.max_old_major is not None and old_t:
        if old_t[0] > rule.max_old_major:
            return False
    if rule.min_new_version is not None:
        req_t = _parse_ver_nums(rule.min_new_version)
        if not new_t or new_t < req_t:
            return False
    return True


BUILTIN_RULES: list[MigrationRule] = [
    # Pydantic v1 -> v2
    MigrationRule(
        package="pydantic",
        symbol="pydantic.BaseModel.dict",
        change_kind=ApiChangeKind.DEPRECATED,
        severity=Severity.WARNING,
        description="BaseModel.dict() is deprecated in Pydantic v2.",
        suggested_fix="Replace `.dict(...)` with `.model_dump(...)`.",
        replacement="pydantic.BaseModel.model_dump",
        min_new_major=2,
        max_old_major=1,
    ),
    MigrationRule(
        package="pydantic",
        symbol="pydantic.BaseModel.json",
        change_kind=ApiChangeKind.DEPRECATED,
        severity=Severity.WARNING,
        description="BaseModel.json() is deprecated in Pydantic v2.",
        suggested_fix="Replace `.json(...)` with `.model_dump_json(...)`.",
        replacement="pydantic.BaseModel.model_dump_json",
        min_new_major=2,
        max_old_major=1,
    ),
    MigrationRule(
        package="pydantic",
        symbol="pydantic.BaseModel.parse_obj",
        change_kind=ApiChangeKind.DEPRECATED,
        severity=Severity.WARNING,
        description="BaseModel.parse_obj() is deprecated in Pydantic v2.",
        suggested_fix="Replace `.parse_obj(data)` with `.model_validate(data)`.",
        replacement="pydantic.BaseModel.model_validate",
        min_new_major=2,
        max_old_major=1,
    ),
    MigrationRule(
        package="pydantic",
        symbol="pydantic.BaseModel.parse_raw",
        change_kind=ApiChangeKind.DEPRECATED,
        severity=Severity.WARNING,
        description="BaseModel.parse_raw() is deprecated in Pydantic v2.",
        suggested_fix="Replace `.parse_raw(raw)` with `.model_validate_json(raw)`.",
        replacement="pydantic.BaseModel.model_validate_json",
        min_new_major=2,
        max_old_major=1,
    ),
    MigrationRule(
        package="pydantic",
        symbol="pydantic.validator",
        change_kind=ApiChangeKind.DEPRECATED,
        severity=Severity.WARNING,
        description="@validator is deprecated in Pydantic v2.",
        suggested_fix="Migrate `@validator` to `@field_validator` with `@classmethod`.",
        replacement="pydantic.field_validator",
        min_new_major=2,
        max_old_major=1,
    ),
    MigrationRule(
        package="pydantic",
        symbol="pydantic.root_validator",
        change_kind=ApiChangeKind.DEPRECATED,
        severity=Severity.WARNING,
        description="@root_validator is deprecated in Pydantic v2.",
        suggested_fix="Migrate `@root_validator` to `@model_validator`.",
        replacement="pydantic.model_validator",
        min_new_major=2,
        max_old_major=1,
    ),
    MigrationRule(
        package="pydantic",
        symbol="pydantic.BaseSettings",
        change_kind=ApiChangeKind.REMOVED,
        severity=Severity.BREAKING,
        description="BaseSettings was moved out of `pydantic` into `pydantic-settings` in v2.",
        suggested_fix="Install `pydantic-settings` and change import to `from pydantic_settings import BaseSettings`.",
        replacement="pydantic_settings.BaseSettings",
        min_new_major=2,
        max_old_major=1,
    ),
    # SQLAlchemy 1.x -> 2.0
    MigrationRule(
        package="sqlalchemy",
        symbol="sqlalchemy.ext.declarative.declarative_base",
        change_kind=ApiChangeKind.DEPRECATED,
        severity=Severity.WARNING,
        description="`declarative_base()` from `sqlalchemy.ext.declarative` is deprecated in SQLAlchemy 2.0.",
        suggested_fix="Import `DeclarativeBase` from `sqlalchemy.orm` and subclass `class Base(DeclarativeBase): pass`.",
        replacement="sqlalchemy.orm.DeclarativeBase",
        min_new_major=2,
        max_old_major=1,
    ),
    MigrationRule(
        package="sqlalchemy",
        symbol="sqlalchemy.orm.declarative_base",
        change_kind=ApiChangeKind.DEPRECATED,
        severity=Severity.WARNING,
        description="`declarative_base()` is superseded by `DeclarativeBase` in SQLAlchemy 2.0.",
        suggested_fix="Subclass `sqlalchemy.orm.DeclarativeBase` instead of calling `declarative_base()`.",
        replacement="sqlalchemy.orm.DeclarativeBase",
        min_new_major=2,
        max_old_major=1,
    ),
    # Pandas 1.x -> 2.0
    MigrationRule(
        package="pandas",
        symbol="pandas.DataFrame.append",
        change_kind=ApiChangeKind.REMOVED,
        severity=Severity.BREAKING,
        description="`DataFrame.append()` was removed in pandas 2.0.",
        suggested_fix="Replace `df.append(other)` with `pandas.concat([df, other])`.",
        replacement="pandas.concat",
        min_new_major=2,
        max_old_major=1,
    ),
    MigrationRule(
        package="pandas",
        symbol="pandas.Series.append",
        change_kind=ApiChangeKind.REMOVED,
        severity=Severity.BREAKING,
        description="`Series.append()` was removed in pandas 2.0.",
        suggested_fix="Replace `s.append(other)` with `pandas.concat([s, other])`.",
        replacement="pandas.concat",
        min_new_major=2,
        max_old_major=1,
    ),
    MigrationRule(
        package="pandas",
        symbol="pandas.DataFrame.iteritems",
        change_kind=ApiChangeKind.REMOVED,
        severity=Severity.BREAKING,
        description="`DataFrame.iteritems()` was removed in pandas 2.0.",
        suggested_fix="Replace `.iteritems()` with `.items()`.",
        replacement="pandas.DataFrame.items",
        min_new_major=2,
        max_old_major=1,
    ),
    # NumPy 1.x -> 2.0
    MigrationRule(
        package="numpy",
        symbol="numpy.float_",
        change_kind=ApiChangeKind.REMOVED,
        severity=Severity.BREAKING,
        description="`np.float_` was removed in NumPy 2.0.",
        suggested_fix="Replace `np.float_` with `np.float64`.",
        replacement="numpy.float64",
        min_new_major=2,
        max_old_major=1,
    ),
    MigrationRule(
        package="numpy",
        symbol="numpy.int_",
        change_kind=ApiChangeKind.BEHAVIOR_CHANGED,
        severity=Severity.WARNING,
        description="`np.int_` changed on Windows to 64-bit by default in NumPy 2.0.",
        suggested_fix="Use explicit `np.int64` or `np.int32` for deterministic sizing.",
        replacement="numpy.int64",
        min_new_major=2,
        max_old_major=1,
    ),
    MigrationRule(
        package="numpy",
        symbol="numpy.string_",
        change_kind=ApiChangeKind.REMOVED,
        severity=Severity.BREAKING,
        description="`np.string_` was removed in NumPy 2.0.",
        suggested_fix="Replace `np.string_` with `np.bytes_`.",
        replacement="numpy.bytes_",
        min_new_major=2,
        max_old_major=1,
    ),
    MigrationRule(
        package="numpy",
        symbol="numpy.row_stack",
        change_kind=ApiChangeKind.DEPRECATED,
        severity=Severity.WARNING,
        description="`np.row_stack` is deprecated in NumPy 2.0.",
        suggested_fix="Replace `np.row_stack` with `np.vstack`.",
        replacement="numpy.vstack",
        min_new_major=2,
        max_old_major=1,
    ),
    # urllib3 1.x -> 2.0
    MigrationRule(
        package="urllib3",
        symbol="urllib3.Retry",
        change_kind=ApiChangeKind.PARAM_RENAMED,
        severity=Severity.BREAKING,
        description="`method_whitelist` parameter in `urllib3.Retry` was removed in v2.0.",
        suggested_fix="Rename `method_whitelist=` to `allowed_methods=`.",
        replacement="allowed_methods",
        affected_param="method_whitelist",
        min_new_major=2,
        max_old_major=1,
    ),
    # Flask 2.x -> 3.0
    MigrationRule(
        package="flask",
        symbol="flask.Flask.before_first_request",
        change_kind=ApiChangeKind.REMOVED,
        severity=Severity.BREAKING,
        description="`app.before_first_request` was removed in Flask 2.3 / 3.0.",
        suggested_fix="Run initialization logic during app factory creation or inside `with app.app_context():`.",
        min_new_major=3,
    ),
    # FastAPI / Starlette
    MigrationRule(
        package="fastapi",
        symbol="fastapi.FastAPI.on_event",
        change_kind=ApiChangeKind.DEPRECATED,
        severity=Severity.WARNING,
        description="`@app.on_event('startup'/'shutdown')` is deprecated in newer FastAPI versions.",
        suggested_fix="Use the `lifespan` async context manager parameter on `FastAPI(lifespan=...)`.",
        min_new_version="0.93.0",
    ),
    # setuptools / pkg_resources
    MigrationRule(
        package="setuptools",
        symbol="pkg_resources",
        change_kind=ApiChangeKind.DEPRECATED,
        severity=Severity.WARNING,
        description="`pkg_resources` is deprecated in modern setuptools and slated for removal.",
        suggested_fix="Migrate to `importlib.metadata` and `importlib.resources` from the Python standard library.",
        replacement="importlib.metadata",
        min_new_version="67.0.0",
    ),
    # Django 4.x / 5.0
    MigrationRule(
        package="django",
        symbol="django.conf.urls.url",
        change_kind=ApiChangeKind.REMOVED,
        severity=Severity.BREAKING,
        description="`django.conf.urls.url()` was removed in Django 4.0.",
        suggested_fix="Replace `url(...)` with `django.urls.re_path(...)` or `django.urls.path(...)`.",
        replacement="django.urls.re_path",
        min_new_major=4,
    ),
    MigrationRule(
        package="django",
        symbol="django.utils.translation.ugettext",
        change_kind=ApiChangeKind.REMOVED,
        severity=Severity.BREAKING,
        description="`ugettext()` was removed in Django 4.0.",
        suggested_fix="Replace `ugettext` with `django.utils.translation.gettext`.",
        replacement="django.utils.translation.gettext",
        min_new_major=4,
    ),
    MigrationRule(
        package="django",
        symbol="django.utils.timezone.utc",
        change_kind=ApiChangeKind.REMOVED,
        severity=Severity.BREAKING,
        description="`django.utils.timezone.utc` alias was removed in Django 5.0.",
        suggested_fix="Use `datetime.timezone.utc` from the Python standard library.",
        replacement="datetime.timezone.utc",
        min_new_major=5,
    ),
    # TensorFlow 2.x
    MigrationRule(
        package="tensorflow",
        symbol="tensorflow.contrib",
        change_kind=ApiChangeKind.REMOVED,
        severity=Severity.BREAKING,
        description="`tf.contrib` was removed in TensorFlow 2.0.",
        suggested_fix="Migrate to `tf.keras`, `tensorflow_addons`, or core TF 2 APIs.",
        min_new_major=2,
        max_old_major=1,
    ),
    MigrationRule(
        package="tensorflow",
        symbol="tensorflow.Session",
        change_kind=ApiChangeKind.REMOVED,
        severity=Severity.BREAKING,
        description="`tf.Session` was removed in TensorFlow 2.0 in favor of eager execution.",
        suggested_fix="Replace `tf.Session` graphs with eager execution or `@tf.function`.",
        min_new_major=2,
        max_old_major=1,
    ),
    # PyTorch 2.x
    MigrationRule(
        package="torch",
        symbol="torch.cuda.amp.autocast",
        change_kind=ApiChangeKind.DEPRECATED,
        severity=Severity.WARNING,
        description="`torch.cuda.amp.autocast` is deprecated in PyTorch 2.4+.",
        suggested_fix="Use `torch.amp.autocast('cuda', ...)` instead.",
        replacement="torch.amp.autocast",
        min_new_version="2.4.0",
    ),
    MigrationRule(
        package="torch",
        symbol="torch.load",
        change_kind=ApiChangeKind.BEHAVIOR_CHANGED,
        severity=Severity.WARNING,
        description="`torch.load()` is moving to `weights_only=True` by default in modern PyTorch for pickle safety.",
        suggested_fix="Pass explicit `weights_only=True` (or `False` only for trusted checkpoints) to `torch.load(...)`.",
        min_new_version="2.4.0",
    ),
    # pytest 8.x
    MigrationRule(
        package="pytest",
        symbol="pytest.warns",
        change_kind=ApiChangeKind.BEHAVIOR_CHANGED,
        severity=Severity.WARNING,
        description="`pytest.warns(None)` was deprecated/removed in pytest 8.x.",
        suggested_fix="Use `warnings.catch_warnings(record=True)` to assert no warnings are emitted.",
        min_new_major=8,
    ),
]


def load_custom_rules(project_root: Path) -> list[MigrationRule]:
    """Load optional user-defined migration rules from .dependency_impact/rules.json."""
    rules_path = project_root / STATE_DIR_NAME / "rules.json"
    if not rules_path.is_file():
        return []
    try:
        raw = json.loads(rules_path.read_text(encoding="utf-8"))
        entries = raw if isinstance(raw, list) else raw.get("rules", [])
        loaded: list[MigrationRule] = []
        for item in entries:
            loaded.append(
                MigrationRule(
                    package=item["package"],
                    symbol=item["symbol"],
                    change_kind=ApiChangeKind(item.get("change_kind", "removed")),
                    severity=Severity(item.get("severity", "breaking")),
                    description=item.get("description", ""),
                    suggested_fix=item.get("suggested_fix", ""),
                    min_new_major=item.get("min_new_major"),
                    max_old_major=item.get("max_old_major"),
                    min_new_version=item.get("min_new_version"),
                    replacement=item.get("replacement"),
                    affected_param=item.get("affected_param"),
                )
            )
        return loaded
    except (OSError, json.JSONDecodeError, KeyError, ValueError):
        return []


def get_matching_rules(
    package: str,
    old_version: str | None,
    new_version: str | None,
    project_root: Path | None = None,
) -> list[ApiChange]:
    """Return ApiChanges from built-in and custom migration rules for a package upgrade."""
    norm = normalize_package_name(package)
    all_rules = list(BUILTIN_RULES)
    if project_root is not None:
        all_rules.extend(load_custom_rules(project_root))

    matched: list[ApiChange] = []
    for rule in all_rules:
        if normalize_package_name(rule.package) != norm:
            continue
        if _rule_applies(rule, old_version, new_version):
            matched.append(
                ApiChange(
                    package=package,
                    symbol=rule.symbol,
                    change_kind=rule.change_kind,
                    severity=rule.severity,
                    description=rule.description,
                    suggested_fix=rule.suggested_fix,
                    replacement=rule.replacement,
                    affected_param=rule.affected_param,
                    old_version=old_version,
                    new_version=new_version,
                )
            )
    return matched
