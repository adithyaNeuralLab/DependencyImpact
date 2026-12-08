"""Runtime behavioral change and regression detection between package versions."""

from __future__ import annotations

import copy
import inspect
import json
import math
import pickle
from dataclasses import asdict, dataclass, field
from typing import Any, Callable


@dataclass
class BehavioralDiff:
    """Single runtime behavioral or regression difference."""

    target: str
    category: str  # output_value, return_type, exception, side_effect, numerical_precision, default_value, serialization, attributes
    severity: str  # breaking, warning
    old_value: str
    new_value: str
    details: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _approx_equal(
    a: Any, b: Any, rtol: float = 1e-6, atol: float = 1e-9
) -> tuple[bool, bool]:
    """Return (values_equal, precision_drifted)."""
    if isinstance(a, (int, float)) and isinstance(b, (int, float)) and not isinstance(a, bool) and not isinstance(b, bool):
        if a == b:
            return True, False
        if math.isnan(a) and math.isnan(b):
            return True, False
        if math.isclose(float(a), float(b), rel_tol=rtol, abs_tol=atol):
            return True, True
        return False, False
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)) and len(a) == len(b):
        drifted = False
        for x, y in zip(a, b):
            eq, dr = _approx_equal(x, y, rtol=rtol, atol=atol)
            if not eq:
                return False, False
            drifted = drifted or dr
        return True, drifted
    if isinstance(a, dict) and isinstance(b, dict) and a.keys() == b.keys():
        drifted = False
        for k in a:
            eq, dr = _approx_equal(a[k], b[k], rtol=rtol, atol=atol)
            if not eq:
                return False, False
            drifted = drifted or dr
        return True, drifted
    return a == b, False


def _execute_probe(
    fn: Callable[..., Any], args: tuple[Any, ...], kwargs: dict[str, Any]
) -> dict[str, Any]:
    a_copy = copy.deepcopy(args)
    kw_copy = copy.deepcopy(kwargs)
    try:
        res = fn(*a_copy, **kw_copy)
        return {
            "ok": True,
            "result": res,
            "type": type(res).__name__,
            "mutated_args": a_copy != args or kw_copy != kwargs,
            "mutated_repr": repr((a_copy, kw_copy)),
            "exc_type": None,
            "exc_msg": None,
        }
    except Exception as exc:
        return {
            "ok": False,
            "result": None,
            "type": None,
            "mutated_args": a_copy != args or kw_copy != kwargs,
            "mutated_repr": repr((a_copy, kw_copy)),
            "exc_type": type(exc).__name__,
            "exc_msg": str(exc),
        }


def detect_function_regression(
    old_fn: Callable[..., Any],
    new_fn: Callable[..., Any],
    test_cases: list[tuple[tuple[Any, ...], dict[str, Any]]],
    name: str | None = None,
    rtol: float = 1e-6,
    atol: float = 1e-9,
) -> list[BehavioralDiff]:
    """Compare outputs, return types, exceptions, side effects, and numerical precision."""
    target = name or getattr(new_fn, "__qualname__", "callable")
    diffs: list[BehavioralDiff] = []

    # 1. Inspect default parameter values
    try:
        old_sig = inspect.signature(old_fn)
        new_sig = inspect.signature(new_fn)
        for pname, old_p in old_sig.parameters.items():
            if pname in new_sig.parameters:
                new_p = new_sig.parameters[pname]
                if old_p.default != new_p.default:
                    diffs.append(
                        BehavioralDiff(
                            target=f"{target}({pname})",
                            category="default_value",
                            severity="warning",
                            old_value=repr(old_p.default),
                            new_value=repr(new_p.default),
                            details=f"Default value for '{pname}' changed from {old_p.default!r} to {new_p.default!r}.",
                        )
                    )
    except (ValueError, TypeError):
        pass

    # 2. Execute test inputs
    for idx, (args, kwargs) in enumerate(test_cases):
        old_run = _execute_probe(old_fn, args, kwargs)
        new_run = _execute_probe(new_fn, args, kwargs)
        case_label = f"{target}[case#{idx}]"

        if old_run["ok"] != new_run["ok"] or old_run["exc_type"] != new_run["exc_type"]:
            diffs.append(
                BehavioralDiff(
                    target=case_label,
                    category="exception",
                    severity="breaking",
                    old_value=f"{old_run['exc_type']}: {old_run['exc_msg']}" if not old_run["ok"] else "returned normally",
                    new_value=f"{new_run['exc_type']}: {new_run['exc_msg']}" if not new_run["ok"] else "returned normally",
                    details="Exception behavior diverged between versions.",
                )
            )
            continue

        if old_run["ok"]:
            if old_run["type"] != new_run["type"]:
                diffs.append(
                    BehavioralDiff(
                        target=case_label,
                        category="return_type",
                        severity="breaking",
                        old_value=str(old_run["type"]),
                        new_value=str(new_run["type"]),
                        details=f"Return type changed from {old_run['type']} to {new_run['type']}.",
                    )
                )

            eq, drifted = _approx_equal(old_run["result"], new_run["result"], rtol=rtol, atol=atol)
            if not eq:
                diffs.append(
                    BehavioralDiff(
                        target=case_label,
                        category="output_value",
                        severity="breaking",
                        old_value=repr(old_run["result"])[:120],
                        new_value=repr(new_run["result"])[:120],
                        details="Function return value changed for identical inputs.",
                    )
                )
            elif drifted:
                diffs.append(
                    BehavioralDiff(
                        target=case_label,
                        category="numerical_precision",
                        severity="warning",
                        old_value=repr(old_run["result"]),
                        new_value=repr(new_run["result"]),
                        details="Floating-point output shifted within tolerance.",
                    )
                )

        if old_run["mutated_args"] != new_run["mutated_args"] or (
            old_run["mutated_args"] and old_run["mutated_repr"] != new_run["mutated_repr"]
        ):
            diffs.append(
                BehavioralDiff(
                    target=case_label,
                    category="side_effect",
                    severity="breaking",
                    old_value=old_run["mutated_repr"],
                    new_value=new_run["mutated_repr"],
                    details="Argument mutation / side effect changed between versions.",
                )
            )

    return diffs


def detect_object_behavior_changes(
    old_obj: Any, new_obj: Any, name: str = "object"
) -> list[BehavioralDiff]:
    """Compare object attributes, JSON serialization, and pickle compatibility."""
    diffs: list[BehavioralDiff] = []

    old_attrs = {a for a in dir(old_obj) if not a.startswith("_")}
    new_attrs = {a for a in dir(new_obj) if not a.startswith("_")}
    removed = sorted(old_attrs - new_attrs)
    if removed:
        diffs.append(
            BehavioralDiff(
                target=name,
                category="attributes",
                severity="breaking",
                old_value=", ".join(removed),
                new_value="<missing>",
                details=f"Public attributes removed on {name}: {', '.join(removed)}.",
            )
        )

    # JSON serialization comparison
    try:
        old_json = json.dumps(old_obj, default=str, sort_keys=True)
        new_json = json.dumps(new_obj, default=str, sort_keys=True)
        if old_json != new_json:
            diffs.append(
                BehavioralDiff(
                    target=name,
                    category="serialization",
                    severity="warning",
                    old_value=old_json[:120],
                    new_value=new_json[:120],
                    details="JSON-serialized representation changed.",
                )
            )
    except Exception:
        pass

    # Pickle roundtrip compatibility
    try:
        old_p = pickle.dumps(old_obj)
        new_p = pickle.dumps(new_obj)
        if (old_p is not None) != (new_p is not None):
            diffs.append(
                BehavioralDiff(
                    target=name,
                    category="serialization",
                    severity="warning",
                    old_value="pickleable",
                    new_value="changed",
                    details="Pickle behavior changed.",
                )
            )
    except Exception as exc:
        diffs.append(
            BehavioralDiff(
                target=name,
                category="serialization",
                severity="warning",
                old_value="pickleable",
                new_value=f"error: {exc}",
                details="Object failed pickle serialization check.",
            )
        )

    return diffs
