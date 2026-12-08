"""Tests for AST project scanner and call-graph resolution."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from dependency_impact.ast_scanner import get_transitive_callers, scan_project
from dependency_impact.models import UsageKind


class TestAstScanner(unittest.TestCase):
    def test_scans_aliases_instances_and_call_graph(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                """
import mylib as ml
from mylib import Client, old_helper as helper

class MyWidget(ml.BaseWidget):
    def render(self):
        client = Client(timeout=5)
        return client.fetch_data("users", legacy=True)

def leaf_handler():
    return helper(1, 2)

def mid_service():
    return leaf_handler()

def api_endpoint():
    return mid_service()
""",
                encoding="utf-8",
            )

            res = scan_project(root, target_packages=["mylib"])
            self.assertEqual(res.files_scanned, 1)

            calls = [u for u in res.usages if u.usage_kind == UsageKind.CALL]
            call_symbols = {u.symbol: u for u in calls}

            self.assertIn("mylib.Client", call_symbols)
            self.assertIn("timeout", call_symbols["mylib.Client"].keyword_args)
            self.assertEqual(call_symbols["mylib.Client"].qualified_enclosing, "MyWidget.render")

            # Instance method resolution: client = Client(...) -> client.fetch_data -> mylib.Client.fetch_data
            self.assertIn("mylib.Client.fetch_data", call_symbols)
            self.assertEqual(call_symbols["mylib.Client.fetch_data"].positional_arg_count, 1)
            self.assertIn("legacy", call_symbols["mylib.Client.fetch_data"].keyword_args)

            # Alias call
            self.assertIn("mylib.old_helper", call_symbols)
            self.assertEqual(call_symbols["mylib.old_helper"].positional_arg_count, 2)
            self.assertEqual(call_symbols["mylib.old_helper"].qualified_enclosing, "leaf_handler")

            # Inheritance
            inh = [u for u in res.usages if u.usage_kind == UsageKind.INHERITANCE]
            self.assertEqual(len(inh), 1)
            self.assertEqual(inh[0].symbol, "mylib.BaseWidget")

            # Transitive callers
            callers = get_transitive_callers("leaf_handler", res.reverse_call_graph)
            self.assertEqual(callers, ["mid_service", "api_endpoint"])


if __name__ == "__main__":
    unittest.main()
