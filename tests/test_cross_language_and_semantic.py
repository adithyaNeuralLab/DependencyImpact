"""Tests for cross-language dependency parsers and semantic code analysis."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from dependency_impact.cross_language import (
    scan_cross_language_manifests,
    scan_cross_language_usages,
)
from dependency_impact.models import UsageKind
from dependency_impact.semantic_analyzer import scan_semantic_patterns


class TestCrossLanguageAndSemantic(unittest.TestCase):
    def test_cross_language_manifests_and_usages(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # JS/TS
            (root / "package.json").write_text(
                '{"dependencies": {"axios": "^1.6.0"}, "devDependencies": {"typescript": "5.3.3"}}',
                encoding="utf-8",
            )
            (root / "index.ts").write_text(
                "import axios from 'axios';\nconst fs = require('fs');\n",
                encoding="utf-8",
            )
            # Java Maven & Gradle
            (root / "pom.xml").write_text(
                "<project><dependencies><dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId><version>32.1.3-jre</version></dependency></dependencies></project>",
                encoding="utf-8",
            )
            (root / "build.gradle").write_text(
                "dependencies { implementation 'org.slf4j:slf4j-api:2.0.9' }",
                encoding="utf-8",
            )
            (root / "Main.java").write_text(
                "import com.google.common.collect.ImmutableList;\n",
                encoding="utf-8",
            )
            # Rust
            (root / "Cargo.toml").write_text(
                '[package]\nname="demo"\n[dependencies]\nserde = "1.0.195"\n',
                encoding="utf-8",
            )
            (root / "main.rs").write_text("use serde::Serialize;\n", encoding="utf-8")
            # Go
            (root / "go.mod").write_text(
                "module example.com/app\ngo 1.21\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n)\n",
                encoding="utf-8",
            )
            (root / "main.go").write_text(
                'package main\nimport (\n  "github.com/gin-gonic/gin"\n)\n',
                encoding="utf-8",
            )
            # .NET
            (root / "App.csproj").write_text(
                '<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>',
                encoding="utf-8",
            )
            (root / "Program.cs").write_text("using Newtonsoft.Json;\n", encoding="utf-8")

            deps = scan_cross_language_manifests(root)
            self.assertIn("npm:axios", deps)
            self.assertIn("maven:com.google.guava:guava", deps)
            self.assertIn("gradle:org.slf4j:slf4j-api", deps)
            self.assertIn("cargo:serde", deps)
            self.assertIn("go:github.com/gin-gonic/gin", deps)
            self.assertIn("nuget:newtonsoft.json", deps)

            usages = scan_cross_language_usages(root)
            pkgs = {u.package for u in usages}
            self.assertIn("axios", pkgs)
            self.assertIn("serde", pkgs)
            self.assertIn("github.com/gin-gonic/gin", pkgs)
            self.assertIn("Newtonsoft.Json", pkgs)

    def test_semantic_patterns_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "dynamic_app.py").write_text(
                """
import importlib
import mylib
from importlib.metadata import entry_points

INSTALLED_APPS = ["mylib.contrib.plugin"]

@mylib.register("hook")
def handler():
    mod = importlib.import_module("mylib.submod")
    fn = getattr(mylib, "legacy_call")
    mylib.Client.timeout = 30
    eps = entry_points(group="mylib.plugins")
    return mod, fn, eps
""",
                encoding="utf-8",
            )
            usages = scan_semantic_patterns(root, target_packages=["mylib"])
            kinds = {u.usage_kind for u in usages}
            self.assertIn(UsageKind.DYNAMIC_IMPORT, kinds)
            self.assertIn(UsageKind.REFLECTION, kinds)
            self.assertIn(UsageKind.MONKEY_PATCH, kinds)
            self.assertIn(UsageKind.DECORATOR, kinds)
            self.assertIn(UsageKind.PLUGIN, kinds)


if __name__ == "__main__":
    unittest.main()
