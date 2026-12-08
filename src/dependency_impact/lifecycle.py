"""Deprecation lifecycle tracker estimating removal risk across releases."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any

from .models import ApiSnapshot, SymbolSpec


@dataclass
class DeprecationLifecycleEntry:
    """Lifecycle status and removal risk prediction for a deprecated API."""

    package: str
    symbol: str
    current_version: str
    deprecated_since: str | None
    planned_removal: str | None
    replacement: str | None
    removal_risk: str  # IMMINENT, HIGH, MODERATE, LOW
    risk_score: int  # 0-100
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _major_num(ver: str | None) -> int | None:
    if not ver:
        return None
    m = re.match(r"^v?(\d+)", ver.strip())
    return int(m.group(1)) if m else None


def _extract_remove_in(text: str) -> str | None:
    m = re.search(
        r"(?:removed in|will be removed in|removal in|drop(?:ped)? in)\s+v?([0-9]+(?:\.[0-9]+)*)",
        text,
        re.IGNORECASE,
    )
    return m.group(1) if m else None


def analyze_deprecation_lifecycle(
    snapshot: ApiSnapshot,
    previous_snapshots: list[ApiSnapshot] | None = None,
) -> list[DeprecationLifecycleEntry]:
    """Track deprecated symbols across versions and estimate removal risk."""
    prev_snaps = sorted(previous_snapshots or [], key=lambda s: s.version)
    curr_major = _major_num(snapshot.version)
    entries: list[DeprecationLifecycleEntry] = []

    for qual, sym in sorted(snapshot.symbols.items()):
        if sym.deprecated is None:
            continue

        since = sym.deprecated.since
        if not since:
            for ps in prev_snaps:
                if qual in ps.symbols and ps.symbols[qual].deprecated is not None:
                    since = ps.version or since
                    break
            if not since:
                since = snapshot.version or None

        remove_in = sym.deprecated.remove_in or _extract_remove_in(
            f"{sym.deprecated.message}\n{sym.docstring}"
        )

        # Estimate risk
        score = 45
        since_major = _major_num(since)
        rem_major = _major_num(remove_in)

        if rem_major is not None and curr_major is not None:
            diff = rem_major - curr_major
            if diff <= 0:
                score = 95
            elif diff == 1:
                score = 80
            else:
                score = 55
        elif since_major is not None and curr_major is not None and curr_major > since_major:
            # Already deprecated in a previous major version -> high removal risk!
            score = 85

        if score >= 90:
            risk = "IMMINENT"
        elif score >= 75:
            risk = "HIGH"
        elif score >= 50:
            risk = "MODERATE"
        else:
            risk = "LOW"

        entries.append(
            DeprecationLifecycleEntry(
                package=snapshot.package,
                symbol=qual,
                current_version=snapshot.version,
                deprecated_since=since,
                planned_removal=remove_in,
                replacement=sym.deprecated.replacement,
                removal_risk=risk,
                risk_score=score,
                message=sym.deprecated.message,
            )
        )

    entries.sort(key=lambda e: (-e.risk_score, e.symbol))
    return entries
