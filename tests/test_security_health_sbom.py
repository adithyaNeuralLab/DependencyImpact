"""Tests for security scanner, license audit, supply chain, SBOM, matrix, and recommender."""

from __future__ import annotations

import json
import tempfile
import unittest
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from dependency_impact.compat_matrix import build_compatibility_matrix, check_python_specifier
from dependency_impact.config import PolicyConfig
from dependency_impact.health_and_supply_chain import (
    analyze_supply_chain,
    audit_licenses,
    generate_sbom,
)
from dependency_impact.manifest import parse_requirements_text
from dependency_impact.recommender import recommend_upgrades
from dependency_impact.security import scan_vulnerabilities


class TestSecurityHealthSbom(unittest.TestCase):
    def test_offline_vulnerabilities_and_recommendations(self) -> None:
        deps = parse_requirements_text("urllib3==1.26.5\npyyaml==5.3.1\n")
        vulns = scan_vulnerabilities(deps, offline=True, include_transitive=False)
        ids = {v.advisory_id for v in vulns}
        self.assertIn("GHSA-34jh-p97f-mpxf", ids)
        self.assertIn("CVE-2020-14343", ids)

        recs = recommend_upgrades(deps, vulnerabilities=vulns, offline=True)
        by_pkg = {r.package.lower(): r for r in recs}
        self.assertEqual(by_pkg["pyyaml"].recommended_version, "5.4")
        self.assertIn("CVE-2020-14343", by_pkg["pyyaml"].fixes_vulnerabilities)

    def test_supply_chain_and_sbom_formats(self) -> None:
        deps = parse_requirements_text("reqeusts==2.31.0\ninternal-auth==1.0.0\npackaging==24.2\n")
        sc = analyze_supply_chain(deps, offline=True)
        risk_types = {f.risk_type for f in sc}
        self.assertIn("typosquatting", risk_types)
        self.assertIn("dependency_confusion", risk_types)

        cdx = json.loads(generate_sbom("demo-app", deps, fmt="cyclonedx", include_transitive=False))
        self.assertEqual(cdx["bomFormat"], "CycloneDX")
        self.assertEqual(len(cdx["components"]), 3)

        spdx = json.loads(generate_sbom("demo-app", deps, fmt="spdx", include_transitive=False))
        self.assertEqual(spdx["spdxVersion"], "SPDX-2.3")
        self.assertEqual(len(spdx["packages"]), 3)

    def test_compat_matrix_and_python_specifier(self) -> None:
        self.assertTrue(check_python_specifier(">=3.10,<3.13", "3.11"))
        self.assertFalse(check_python_specifier(">=3.10,<3.13", "3.9"))
        self.assertFalse(check_python_specifier(">=3.10,<3.13", "3.13"))

        deps = parse_requirements_text("tensorflow==2.15.0\nnumpy==2.0.0\n")
        matrix = build_compatibility_matrix(deps, offline=True)
        self.assertEqual(len(matrix["combination_conflicts"]), 1)

    def test_license_audit(self) -> None:
        meta = Message()
        meta["Name"] = "packaging"
        meta["License-Expression"] = "MIT"
        fake_dist = SimpleNamespace(metadata=meta)

        deps = parse_requirements_text("packaging==24.2\n")
        with patch(
            "dependency_impact.health_and_supply_chain.importlib_metadata.distribution",
            return_value=fake_dist,
        ):
            lics = audit_licenses(
                deps,
                policy=PolicyConfig(project_license="MIT"),
                include_transitive=False,
            )
        self.assertEqual(len(lics), 1)
        self.assertEqual(lics[0].spdx_id, "MIT")
        self.assertEqual(lics[0].status, "compatible")


if __name__ == "__main__":
    unittest.main()
