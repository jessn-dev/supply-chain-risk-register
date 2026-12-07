#!/usr/bin/env python3
"""Continuous Supply Chain Risk Scanner & GitOps Risk Register Synchronizer.

1. Ingests CycloneDX SBOMs (Syft output) + optional Grype vulnerability reports.
2. Enriches packages via OSV.dev, FIRST.org EPSS, CISA KEV, and OpenSSF Scorecard APIs.
3. Reconciles `/risk-register/RISK-*.yaml` (auto-opens new risks, preserves PR-approved
   risk acceptances, auto-reopens expired acceptances, and auto-mitigates fixed CVEs).
4. Builds an interactive Static HTML Risk Register Dashboard (Inherent vs. Residual 5x5
   Heatmaps, SLA Breach Countdown, SBOM Dependency Tree, Audit Log).
5. Evaluates dynamic Application Risk Score and optionally blocks CI/CD deployment
   (`--enforce-policy-gate`).
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from src.dashboard_builder import write_dashboard_artifacts
from src.intel_clients import SupplyChainIntelClient
from src.models import AppRiskReport, OpenSsfHealth, SbomComponent, VulnerabilityFinding
from src.risk_engine import (
    build_findings_for_sbom,
    evaluate_application_gate,
    load_risk_policy,
    sync_risk_register_files,
)
from src.sbom_parser import parse_grype_report, parse_target_manifest

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_TARGETS = [
    BASE_DIR / "targets" / "owasp-juice-shop-v15.0.0" / "package.json",
    BASE_DIR / "targets" / "apache-log4j-2.14.1" / "pom.xml",
    BASE_DIR / "targets" / "owasp-webgoat-v2023.8" / "pom.xml",
    BASE_DIR / "targets" / "legacy-python-api" / "requirements.txt",
    BASE_DIR / "targets" / "juice-shop-sbom.cdx.json",
]
DEFAULT_POLICY = BASE_DIR / "config" / "risk_policy.json"
DEFAULT_REGISTER_DIR = BASE_DIR / "risk-register"
DEFAULT_OUTPUT_DIR = BASE_DIR / "output"
DEFAULT_OFFLINE_SNAPSHOT = BASE_DIR / "data" / "offline_intel_snapshot.json"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Scan SBOMs against OSV.dev/EPSS/CISA KEV/OpenSSF Scorecard, sync Git-tracked "
            "YAML Risk Register entries, generate an interactive HTML dashboard, and enforce "
            "CI/CD deployment policy gates."
        )
    )
    parser.add_argument(
        "--sbom",
        action="append",
        default=None,
        help="Path to a CycloneDX JSON SBOM file (can be passed multiple times).",
    )
    parser.add_argument(
        "--grype-report",
        default=None,
        help="Optional Anchore Grype JSON scan report to merge alongside OSV.dev findings.",
    )
    parser.add_argument(
        "--policy",
        default=str(DEFAULT_POLICY),
        help=f"Path to risk policy JSON (default: {DEFAULT_POLICY}).",
    )
    parser.add_argument(
        "--register-dir",
        default=str(DEFAULT_REGISTER_DIR),
        help=f"Directory of Git-tracked YAML risk files (default: {DEFAULT_REGISTER_DIR}).",
    )
    parser.add_argument(
        "--output-dir",
        default=str(DEFAULT_OUTPUT_DIR),
        help=f"Directory for HTML dashboard, Markdown summary, and JSON snapshot (default: {DEFAULT_OUTPUT_DIR}).",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Use local offline threat/OpenSSF snapshot instead of live public APIs.",
    )
    parser.add_argument(
        "--fallback-offline",
        action="store_true",
        help="Fall back to local offline snapshot if a live API call fails.",
    )
    parser.add_argument(
        "--offline-snapshot",
        default=str(DEFAULT_OFFLINE_SNAPSHOT),
        help=f"Path to offline intelligence snapshot JSON (default: {DEFAULT_OFFLINE_SNAPSHOT}).",
    )
    parser.add_argument(
        "--export-offline-snapshot",
        default=None,
        help="Optional path to save live OSV/EPSS/KEV/OpenSSF results as a reusable offline snapshot.",
    )
    parser.add_argument(
        "--as-of-date",
        default=None,
        help="Override current date (YYYY-MM-DD) for deterministic SLA / expiration testing.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Do not write changes to /risk-register/*.yaml files.",
    )
    parser.add_argument(
        "--enforce-policy-gate",
        action="store_true",
        help="Exit with code 2 if any scanned application fails the deployment policy gate.",
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    return parser


def _export_snapshot(
    all_components: list[SbomComponent],
    vulns_by_ref: dict[str, list[dict[str, Any]]],
    epss_map: dict[str, tuple[float, float]],
    kev_set: set[str],
    openssf_by_repo: dict[str, OpenSsfHealth],
    dest_path: str | Path,
) -> Path:
    osv_vulns: dict[str, list[dict[str, Any]]] = {}
    referenced_cves: set[str] = set()
    for comp in all_components:
        vlist = vulns_by_ref.get(comp.bom_ref, [])
        if vlist:
            osv_vulns[comp.display_name] = vlist
            for v in vlist:
                referenced_cves.add(str(v.get("cve_id", "")).upper())

    payload = {
        "captured_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "osv_vulns": osv_vulns,
        "epss": {
            cid: {"epss": round(prob, 5), "percentile": round(pct, 5)}
            for cid, (prob, pct) in epss_map.items()
        },
        "cisa_kev": sorted(referenced_cves & kev_set),
        "openssf": {k: v.to_dict() for k, v in openssf_by_repo.items()},
    }
    dest = Path(dest_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return dest


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
    )

    today_dt: date = (
        datetime.strptime(args.as_of_date, "%Y-%m-%d").date()
        if args.as_of_date
        else datetime.now(timezone.utc).date()
    )

    policy = load_risk_policy(args.policy)
    sbom_paths = [Path(p) for p in args.sbom] if args.sbom else DEFAULT_TARGETS
    grype_by_pkg = parse_grype_report(args.grype_report) if args.grype_report else {}

    client = SupplyChainIntelClient(
        offline=args.offline,
        fallback_to_offline=args.fallback_offline,
        offline_snapshot_path=args.offline_snapshot,
    )

    parsed_repos: list[tuple[str, str, list[SbomComponent]]] = []
    all_components: list[SbomComponent] = []

    for spath in sbom_paths:
        repo_name, comps = parse_target_manifest(spath)
        parsed_repos.append((repo_name, str(spath), comps))
        all_components.extend(comps)

    # 1. Batch query OSV.dev + merge optional Grype findings
    vulns_by_ref = client.query_osv_batch(all_components)
    if grype_by_pkg:
        for comp in all_components:
            extra = grype_by_pkg.get((comp.name, comp.version), [])
            if extra:
                existing_cves = {v["cve_id"] for v in vulns_by_ref.get(comp.bom_ref, [])}
                for item in extra:
                    if item["cve_id"] not in existing_cves:
                        vulns_by_ref.setdefault(comp.bom_ref, []).append(item)

    # 2. Batch query FIRST.org EPSS + CISA KEV + OpenSSF Scorecard
    all_cves = [
        str(v.get("cve_id", "")).upper()
        for vlist in vulns_by_ref.values()
        for v in vlist
        if v.get("cve_id")
    ]
    epss_map = client.query_epss_batch(all_cves)
    kev_set = client.get_cisa_kev_set()

    openssf_by_repo: dict[str, OpenSsfHealth] = {}
    for comp in all_components:
        if comp.github_repo and comp.github_repo not in openssf_by_repo:
            openssf_by_repo[comp.github_repo] = client.query_openssf_scorecard(comp.github_repo)

    if args.export_offline_snapshot:
        snap = _export_snapshot(
            all_components,
            vulns_by_ref,
            epss_map,
            kev_set,
            openssf_by_repo,
            args.export_offline_snapshot,
        )
        print(f"Exported offline intelligence snapshot -> {snap}")

    # 3. Build & score all findings across scanned repositories
    all_findings: list[VulnerabilityFinding] = []
    scanned_repo_names: set[str] = set()
    for repo_name, _, comps in parsed_repos:
        scanned_repo_names.add(repo_name)
        repo_findings = build_findings_for_sbom(
            repo_name, comps, vulns_by_ref, epss_map, kev_set, openssf_by_repo, policy
        )
        all_findings.extend(repo_findings)

    # 4. Sync Git-tracked YAML Risk Register (`/risk-register/RISK-*.yaml`)
    entries, sync_stats = sync_risk_register_files(
        args.register_dir,
        all_findings,
        scanned_repo_names,
        policy,
        today=today_dt,
        write_files=not args.dry_run,
    )

    # 5. Evaluate Application Risk Score & Deployment Policy Gate per repo
    app_reports: list[AppRiskReport] = []
    for repo_name, spath, comps in parsed_repos:
        repo_entries = [e for e in entries if e.repository == repo_name]
        repo_openssf = {
            c.github_repo: openssf_by_repo[c.github_repo]
            for c in comps
            if c.github_repo and c.github_repo in openssf_by_repo
        }
        app_reports.append(
            evaluate_application_gate(
                repo_name, spath, comps, repo_entries, repo_openssf, policy
            )
        )

    # 6. Build Static Interactive HTML Dashboard, Markdown Summary & JSON Snapshot
    artifacts = write_dashboard_artifacts(
        entries, app_reports, args.output_dir, today=today_dt
    )

    print("\n=== Supply Chain Deployment Policy Gate ===")
    for r in app_reports:
        print(
            f"  [{r.deployment_gate:<5}] {r.repository:<26} "
            f"App Risk Score: {r.application_risk_score:>5.1f}/{r.policy_max_score:.0f} | "
            f"Open: {r.open_risks} (KEV: {r.cisa_kev_open_count}, Crit: {r.critical_open_count}) | "
            f"Accepted: {r.accepted_risks} | Mitigated: {r.mitigated_risks}"
        )
        for reason in r.gate_reasons:
            print(f"          -> {reason}")

    print(
        f"\nGitOps Risk Register Sync ({args.register_dir}): "
        f"created={sync_stats['created']}, updated={sync_stats['updated']}, "
        f"reopened_expired={sync_stats['reopened_expired']}, auto_mitigated={sync_stats['auto_mitigated']}"
    )
    print(
        "Dashboard artifacts written:\n"
        f"  - Static HTML Dashboard : {artifacts['html']}\n"
        f"  - Markdown Summary      : {artifacts['markdown']}\n"
        f"  - JSON Scan Snapshot    : {artifacts['json']}"
    )

    blocked = any(r.deployment_gate == "BLOCK" for r in app_reports)
    if args.enforce_policy_gate and blocked:
        print("\nPOLICY GATE BLOCKED: One or more applications exceeded risk appetite.")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
