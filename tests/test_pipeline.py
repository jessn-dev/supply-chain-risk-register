"""Unit tests for the Supply Chain Risk Pipeline & Live Risk Register as Code."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

import sync_risk_register
from src.risk_engine import (
    evaluate_application_gate,
    load_risk_policy,
    load_risk_register,
    score_vulnerability_finding,
    sync_risk_register_files,
)
from src.sbom_parser import (
    parse_cyclonedx_sbom,
    parse_grype_report,
    parse_maven_pom_xml,
    parse_npm_package_json,
    parse_requirements_txt,
)
from src.models import VulnerabilityFinding
from src.yaml_io import dump_yaml, load_yaml, save_yaml_file

ROOT_DIR = Path(__file__).resolve().parent.parent
POLICY_PATH = ROOT_DIR / "config" / "risk_policy.json"
JUICE_SBOM = ROOT_DIR / "targets" / "juice-shop-sbom.cdx.json"
LOG4J_SBOM = ROOT_DIR / "targets" / "log4j-service-sbom.cdx.json"
OFFLINE_SNAP = ROOT_DIR / "data" / "offline_intel_snapshot.json"


class TestYamlAndSbom(unittest.TestCase):
    def test_yaml_roundtrip(self) -> None:
        sample = {
            "risk_id": "RISK-2026-001",
            "title": "CVE-2021-44228: Remote Code Execution in log4j",
            "cisa_kev": True,
            "cvss_score": 10.0,
            "openssf_score": None,
            "compensating_controls": ["WAF rule #104", "Egress blocked"],
            "audit_log": [
                {"date": "2026-12-06", "actor": "ci-bot", "action": "CREATED", "note": "Detected: critical"}
            ],
        }
        dumped = dump_yaml(sample, header_comment="Test header")
        reloaded = load_yaml(dumped)
        self.assertEqual(reloaded, sample)

    def test_cyclonedx_direct_and_transitive_parsing(self) -> None:
        repo, comps = parse_cyclonedx_sbom(JUICE_SBOM)
        self.assertEqual(repo, "owasp-juice-shop")
        self.assertEqual(len(comps), 8)
        lodash = next(c for c in comps if c.name == "lodash")
        self.assertTrue(lodash.is_transitive)
        self.assertGreaterEqual(len(lodash.introduced_by), 1)
        express = next(c for c in comps if c.name == "express")
        self.assertFalse(express.is_transitive)

    def test_real_pinned_oss_manifests_parse_cleanly(self) -> None:
        js_repo, js_comps = parse_npm_package_json(
            ROOT_DIR / "targets" / "owasp-juice-shop-v15.0.0" / "package.json"
        )
        self.assertEqual(js_repo, "owasp-juice-shop-v15.0.0")
        self.assertGreaterEqual(len(js_comps), 20)

        l4j_repo, l4j_comps = parse_maven_pom_xml(
            ROOT_DIR / "targets" / "apache-log4j-2.14.1" / "pom.xml"
        )
        self.assertEqual(l4j_repo, "apache-log4j-2.14.1")
        self.assertTrue(
            any(c.name == "org.apache.logging.log4j:log4j-core" and c.version == "2.14.1" for c in l4j_comps)
        )

        wg_repo, wg_comps = parse_maven_pom_xml(
            ROOT_DIR / "targets" / "owasp-webgoat-v2023.8" / "pom.xml"
        )
        self.assertEqual(wg_repo, "owasp-webgoat-v2023.8")
        self.assertGreaterEqual(len(wg_comps), 1)

        py_repo, py_comps = parse_requirements_txt(
            ROOT_DIR / "targets" / "legacy-python-api" / "requirements.txt"
        )
        self.assertEqual(py_repo, "legacy-python-api")
        self.assertEqual(len(py_comps), 7)

    def test_historical_risk_register_loads(self) -> None:
        all_entries = load_risk_register(ROOT_DIR / "risk-register", include_historical=True)
        hist_ids = [e.risk_id for e in all_entries if e.risk_id.startswith("HIST-")]
        self.assertGreaterEqual(len(hist_ids), 12)
        self.assertIn("HIST-2024-001", hist_ids)  # XZ Utils CVE-2024-3094

    def test_grype_report_parser(self) -> None:
        grype_sample = {
            "matches": [
                {
                    "vulnerability": {
                        "id": "CVE-2021-44228",
                        "severity": "Critical",
                        "description": "Log4Shell RCE",
                        "cvss": [{"metrics": {"baseScore": 10.0}}],
                        "fix": {"versions": ["2.17.1"]},
                    },
                    "artifact": {"name": "log4j-core", "version": "2.14.1"},
                }
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            gpath = Path(tmp) / "grype.json"
            gpath.write_text(json.dumps(grype_sample), encoding="utf-8")
            parsed = parse_grype_report(gpath)
            self.assertIn(("log4j-core", "2.14.1"), parsed)
            self.assertEqual(parsed[("log4j-core", "2.14.1")][0]["cvss_score"], 10.0)


class TestGitOpsRiskLifecycle(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = load_risk_policy(POLICY_PATH)

    def test_kev_scoring_triggers_critical_tier(self) -> None:
        finding = VulnerabilityFinding(
            finding_key="svc::log4j::CVE-2021-44228",
            finding_type="Vulnerability",
            repository="svc",
            component_name="log4j-core",
            component_version="2.14.1",
            ecosystem="Maven",
            purl="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            cve_id="CVE-2021-44228",
            advisory_id="GHSA-jfh8-c2jp-5v3q",
            title="Log4Shell",
            summary="RCE",
            cvss_score=10.0,
            severity="Critical",
            epss_probability=0.97,
            epss_percentile=0.999,
            cisa_kev=True,
            fixed_version="2.17.1",
            license_id="Apache-2.0",
            openssf_score=6.0,
            is_transitive=True,
        )
        scored = score_vulnerability_finding(finding, self.policy)
        self.assertEqual(scored.risk_tier, "Critical")
        self.assertGreaterEqual(scored.inherent_risk_score, 85.0)
        self.assertEqual(scored.inherent_likelihood, 5)
        self.assertEqual(scored.inherent_impact, 5)

    def test_pr_acceptance_preservation_expiration_reopen_and_auto_mitigation(self) -> None:
        f1 = score_vulnerability_finding(
            VulnerabilityFinding(
                finding_key="demo-app::lodash::CVE-2021-23337",
                finding_type="Vulnerability",
                repository="demo-app",
                component_name="lodash",
                component_version="4.17.15",
                ecosystem="npm",
                purl="pkg:npm/lodash@4.17.15",
                cve_id="CVE-2021-23337",
                advisory_id="GHSA-35jh-r3h4-6jhm",
                title="Command injection in lodash",
                summary="lodash template command injection",
                cvss_score=8.8,
                severity="High",
                epss_probability=0.30,
                epss_percentile=0.85,
                cisa_kev=False,
                fixed_version="4.17.21",
                license_id="MIT",
                openssf_score=6.4,
                is_transitive=True,
            ),
            self.policy,
        )

        with tempfile.TemporaryDirectory() as tmp:
            reg_dir = Path(tmp) / "risk-register"
            # Step 1: Initial scan auto-creates RISK-2026-001.yaml
            entries, stats = sync_risk_register_files(
                reg_dir, [f1], {"demo-app"}, self.policy, today=date(2026, 12, 1)
            )
            self.assertEqual(stats["created"], 1)
            self.assertEqual(entries[0].risk_id, "RISK-2026-001")
            self.assertEqual(entries[0].status, "Open")

            # Step 2: Simulate Engineering PR accepting the risk until 2026-12-31
            yml_path = reg_dir / "RISK-2026-001.yaml"
            data = load_yaml(yml_path.read_text(encoding="utf-8"))
            data["status"] = "Accepted"
            data["approved_by"] = "@ciso"
            data["pr_reference"] = "PR #10"
            data["expiration_date"] = "2026-12-31"
            data["compensating_controls"] = ["WAF virtual patch"]
            save_yaml_file(yml_path, data)

            # Re-scan BEFORE expiration -> acceptance preserved & residual score lowered
            entries2, stats2 = sync_risk_register_files(
                reg_dir, [f1], {"demo-app"}, self.policy, today=date(2026, 12, 15)
            )
            self.assertEqual(entries2[0].status, "Accepted")
            self.assertLess(entries2[0].residual_risk_score, entries2[0].inherent_risk_score)
            self.assertEqual(stats2["reopened_expired"], 0)

            # Step 3: Re-scan AFTER expiration -> automatically reopened!
            entries3, stats3 = sync_risk_register_files(
                reg_dir, [f1], {"demo-app"}, self.policy, today=date(2027, 1, 5)
            )
            self.assertEqual(entries3[0].status, "Open")
            self.assertEqual(stats3["reopened_expired"], 1)
            self.assertEqual(entries3[0].audit_log[-1]["action"], "AUTO_REOPENED")

            # Step 4: Patched in next scan (0 findings) -> automatically mitigated!
            entries4, stats4 = sync_risk_register_files(
                reg_dir, [], {"demo-app"}, self.policy, today=date(2027, 1, 10)
            )
            self.assertEqual(entries4[0].status, "Mitigated")
            self.assertEqual(entries4[0].residual_risk_score, 0.0)
            self.assertEqual(stats4["auto_mitigated"], 1)

    def test_end_to_end_cli_policy_gate_and_html_dashboard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reg_dir = Path(tmp) / "risk-register"
            out_dir = Path(tmp) / "output"
            exit_code = sync_risk_register.main(
                [
                    "--sbom",
                    str(JUICE_SBOM),
                    "--sbom",
                    str(LOG4J_SBOM),
                    "--register-dir",
                    str(reg_dir),
                    "--output-dir",
                    str(out_dir),
                    "--offline",
                    "--offline-snapshot",
                    str(OFFLINE_SNAP),
                    "--enforce-policy-gate",
                ]
            )
            self.assertEqual(exit_code, 2)  # Blocked by CISA KEV + high App Risk Score
            self.assertTrue((reg_dir / "manifest.json").exists())
            self.assertGreater(len(list(reg_dir.glob("RISK-*.yaml"))), 10)

            html_path = out_dir / "risk_register_dashboard.html"
            self.assertTrue(html_path.exists())
            html_content = html_path.read_text(encoding="utf-8")
            self.assertIn("Inherent Risk Heatmap", html_content)
            self.assertIn("Residual Risk Heatmap", html_content)
            self.assertIn("CISA KEV", html_content)


if __name__ == "__main__":
    unittest.main()
