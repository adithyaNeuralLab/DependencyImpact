"""Tests for API extraction, deprecation detection, and signature diffing."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from dependency_impact.api_extractor import extract_api_from_source
from dependency_impact.diff_engine import diff_api_snapshots
from dependency_impact.models import ApiChangeKind, Severity


class TestApiExtractorAndDiff(unittest.TestCase):
    def test_detects_breaking_changes_and_deprecations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            v1_dir = root / "v1" / "mylib"
            v2_dir = root / "v2" / "mylib"
            v1_dir.mkdir(parents=True)
            v2_dir.mkdir(parents=True)

            (v1_dir / "__init__.py").write_text(
                "from .core import Client, compute_score, legacy_func, old_removed\n",
                encoding="utf-8",
            )
            (v1_dir / "core.py").write_text(
                """
def compute_score(x, y, mode="fast"):
    return x + y

def legacy_func(a):
    return a

def old_removed():
    return 1

class Client:
    def __init__(self, host, timeout=10):
        self.host = host

    def fetch(self, endpoint, retries=3):
        return endpoint
""",
                encoding="utf-8",
            )

            (v2_dir / "__init__.py").write_text(
                "from .core import Client, compute_score, legacy_func\n",
                encoding="utf-8",
            )
            (v2_dir / "core.py").write_text(
                """
import warnings

def compute_score(x, y, *, weight, strategy="fast"):
    return x + y

def legacy_func(a):
    warnings.warn("legacy_func is deprecated; use compute_score instead", DeprecationWarning)
    return a

class Client:
    def __init__(self, host, timeout_sec=10):
        self.host = host

    def fetch(self, endpoint):
        return endpoint
""",
                encoding="utf-8",
            )

            snap_v1 = extract_api_from_source(v1_dir, "mylib", "1.0.0")
            snap_v2 = extract_api_from_source(v2_dir, "mylib", "2.0.0")

            # Check re-export + deprecation extraction
            self.assertIn("mylib.Client.fetch", snap_v1.symbols)
            self.assertIsNone(snap_v2.symbols["mylib"].deprecated)
            self.assertIsNotNone(snap_v2.symbols["mylib.legacy_func"].deprecated)
            self.assertEqual(
                snap_v2.symbols["mylib.legacy_func"].deprecated.replacement,
                "compute_score",
            )

            changes = diff_api_snapshots(snap_v1, snap_v2)
            by_sym_kind = {(c.symbol, c.change_kind): c for c in changes}

            self.assertIn(("mylib.old_removed", ApiChangeKind.REMOVED), by_sym_kind)
            self.assertIn(("mylib.compute_score", ApiChangeKind.PARAM_REMOVED), by_sym_kind)
            self.assertIn(("mylib.compute_score", ApiChangeKind.PARAM_REQUIRED_ADDED), by_sym_kind)
            self.assertIn(("mylib.Client.__init__", ApiChangeKind.PARAM_RENAMED), by_sym_kind)
            self.assertEqual(
                by_sym_kind[("mylib.Client.__init__", ApiChangeKind.PARAM_RENAMED)].replacement,
                "timeout_sec",
            )
            self.assertIn(("mylib.Client.fetch", ApiChangeKind.PARAM_REMOVED), by_sym_kind)
            self.assertIn(("mylib.legacy_func", ApiChangeKind.DEPRECATED), by_sym_kind)
            self.assertEqual(
                by_sym_kind[("mylib.legacy_func", ApiChangeKind.DEPRECATED)].severity,
                Severity.WARNING,
            )


if __name__ == "__main__":
    unittest.main()
