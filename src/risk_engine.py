"""Dynamic supply-chain risk scoring, SLA policy enforcement, and GitOps YAML register sync."""

from __future__ import annotations

import json
import re
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .models import (
    AppRiskReport,
    OpenSsfHealth,
    RiskRegisterEntry,
    SbomComponent,
    VulnerabilityFinding,
)
from .yaml_io import load_yaml_file, save_yaml_file

YAML_HEADER = (
    "Managed by Continuous Supply Chain Risk Pipeline (sync_risk_register.py)\n"
    "To accept a risk temporarily, open a Pull Request setting:\n"
    "  status: Accepted\n"
    "  business_justification: \"<reason>\"\n"
    "  approved_by: \"<approver>\"\n"
    "  pr_reference: \"PR #<num>\"\n"
    "  expiration_date: \"YYYY-MM-DD\""
)


def load_risk_policy(policy_path: str | Path) -> dict[str, Any]:
    path = Path(policy_path)
    if not path.exists():
        raise FileNotFoundError(f"Risk policy file not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _tier_from_score(score: float, policy: dict[str, Any]) -> str:
    tiers = sorted(policy["risk_tiers"], key=lambda t: float(t["min_score"]), reverse=True)
    for t in tiers:
        if score >= float(t["min_score"]):
            return str(t["name"])
    return "Low"


def _likelihood_from_signals(epss: float, cisa_kev: bool, openssf: float | None) -> int:
    if cisa_kev or epss >= 0.70:
        return 5
    if epss >= 0.35:
        return 4
    if epss >= 0.12 or (openssf is not None and openssf < 4.5):
        return 3
    if epss >= 0.03:
        return 2
    return 1


def _impact_from_cvss(cvss: float, is_transitive: bool = False) -> int:
    if cvss >= 9.0:
        return 5
    if cvss >= 7.5:
        return 4
    if cvss >= 5.5:
        return 3 if not is_transitive else 2
    if cvss >= 3.0:
        return 2
    return 1


def score_vulnerability_finding(
    finding: VulnerabilityFinding, policy: dict[str, Any]
) -> VulnerabilityFinding:
    """Compute inherent risk score (0-100), 5x5 likelihood/impact, and risk tier."""
    weights = policy["scoring_weights"]

    if finding.finding_type == "License Violation":
        finding.inherent_risk_score = 72.0
        finding.inherent_likelihood = 4
        finding.inherent_impact = 4
        finding.risk_tier = _tier_from_score(72.0, policy)
        return finding

    if finding.finding_type == "Maintainer Health":
        os_score = finding.openssf_score if finding.openssf_score is not None else 5.0
        raw = max(25.0, min(70.0, (10.0 - os_score) * 9.0))
        finding.inherent_risk_score = round(raw, 1)
        finding.inherent_likelihood = 3 if os_score < 4.0 else 2
        finding.inherent_impact = 3
        finding.risk_tier = _tier_from_score(finding.inherent_risk_score, policy)
        return finding

    cvss_pts = (min(max(finding.cvss_score, 0.0), 10.0) / 10.0) * 100.0 * float(
        weights["cvss_weight"]
    )
    epss_pts = min(max(finding.epss_probability, 0.0), 1.0) * 100.0 * float(
        weights["epss_weight"]
    )
    kev_pts = float(weights["kev_bonus_points"]) if finding.cisa_kev else 0.0

    openssf_pts = 0.0
    if finding.openssf_score is not None and finding.openssf_score < 7.0:
        openssf_pts = ((7.0 - finding.openssf_score) / 7.0) * float(
            weights["openssf_penalty_max"]
        )

    total = min(100.0, round(cvss_pts + epss_pts + kev_pts + openssf_pts, 1))
    if finding.cisa_kev:
        total = max(total, 85.0)

    finding.inherent_risk_score = total
    finding.inherent_likelihood = _likelihood_from_signals(
        finding.epss_probability, finding.cisa_kev, finding.openssf_score
    )
    finding.inherent_impact = _impact_from_cvss(finding.cvss_score, finding.is_transitive)
    finding.risk_tier = _tier_from_score(total, policy)
    return finding


def build_findings_for_sbom(
    repository: str,
    components: list[SbomComponent],
    vulns_by_ref: dict[str, list[dict[str, Any]]],
    epss_map: dict[str, tuple[float, float]],
    kev_set: set[str],
    openssf_by_repo: dict[str, OpenSsfHealth],
    policy: dict[str, Any],
) -> list[VulnerabilityFinding]:
    """Assemble and score all vulnerability, license, and maintainer-health findings."""
    triggers = policy["risk_register_triggers"]
    restricted_licenses = {lic.upper() for lic in triggers.get("restricted_licenses", [])}
    min_openssf = float(triggers.get("min_openssf_score_threshold", 4.5))

    findings: list[VulnerabilityFinding] = []
    seen_keys: set[str] = set()

    for comp in components:
        health = openssf_by_repo.get(comp.github_repo) if comp.github_repo else None
        os_score = health.score if health else None

        # 1. CVE / OSV / Grype vulnerability findings
        comp_vulns = vulns_by_ref.get(comp.bom_ref, [])
        for v in comp_vulns:
            cve_id = str(v.get("cve_id") or v.get("advisory_id") or "UNKNOWN").upper()
            fkey = f"{repository}::{comp.name}::{cve_id}"
            if fkey in seen_keys:
                continue
            seen_keys.add(fkey)

            epss_prob, epss_pct = epss_map.get(cve_id, (0.02, 0.25))
            is_kev = cve_id in kev_set

            finding = VulnerabilityFinding(
                finding_key=fkey,
                finding_type="Vulnerability",
                repository=repository,
                component_name=comp.name,
                component_version=comp.version,
                ecosystem=comp.ecosystem,
                purl=comp.purl,
                cve_id=cve_id,
                advisory_id=str(v.get("advisory_id") or cve_id),
                title=f"{cve_id} in {comp.name}@{comp.version}",
                summary=str(v.get("summary") or f"Vulnerability {cve_id} affecting {comp.display_name}."),
                cvss_score=float(v.get("cvss_score", 5.5)),
                severity=str(v.get("severity", "Medium")),
                epss_probability=round(epss_prob, 4),
                epss_percentile=round(epss_pct, 4),
                cisa_kev=is_kev,
                fixed_version=v.get("fixed_version"),
                license_id=comp.license_id,
                openssf_score=os_score,
                is_transitive=comp.is_transitive,
                introduced_by=list(comp.introduced_by),
            )
            findings.append(score_vulnerability_finding(finding, policy))

        # 2. Restricted license compliance violation
        if comp.license_id.upper() in restricted_licenses:
            fkey = f"{repository}::{comp.name}::LICENSE-{comp.license_id.upper()}"
            if fkey not in seen_keys:
                seen_keys.add(fkey)
                finding = VulnerabilityFinding(
                    finding_key=fkey,
                    finding_type="License Violation",
                    repository=repository,
                    component_name=comp.name,
                    component_version=comp.version,
                    ecosystem=comp.ecosystem,
                    purl=comp.purl,
                    cve_id=f"LICENSE-{comp.license_id.upper()}",
                    advisory_id=f"POLICY-LIC-{comp.license_id.upper()}",
                    title=f"Restricted copyleft license ({comp.license_id}) in {comp.name}@{comp.version}",
                    summary=(
                        f"Component {comp.display_name} uses {comp.license_id}, which violates "
                        "corporate OSS license policy for proprietary distribution."
                    ),
                    cvss_score=0.0,
                    severity="High",
                    epss_probability=0.0,
                    epss_percentile=0.0,
                    cisa_kev=False,
                    fixed_version="Replace with MIT/Apache-2.0 alternative",
                    license_id=comp.license_id,
                    openssf_score=os_score,
                    is_transitive=comp.is_transitive,
                    introduced_by=list(comp.introduced_by),
                )
                findings.append(score_vulnerability_finding(finding, policy))

        # 3. Upstream maintainer abandonment / low OpenSSF Scorecard health (even with 0 CVEs)
        if os_score is not None and os_score < min_openssf and not comp_vulns:
            fkey = f"{repository}::{comp.name}::OPENSSF-LOW-HEALTH"
            if fkey not in seen_keys:
                seen_keys.add(fkey)
                finding = VulnerabilityFinding(
                    finding_key=fkey,
                    finding_type="Maintainer Health",
                    repository=repository,
                    component_name=comp.name,
                    component_version=comp.version,
                    ecosystem=comp.ecosystem,
                    purl=comp.purl,
                    cve_id="OPENSSF-LOW-HEALTH",
                    advisory_id=f"SCORECARD-{comp.github_repo}",
                    title=f"Low OpenSSF Scorecard ({os_score}/10) for upstream {comp.name}",
                    summary=(
                        f"Upstream repository {comp.github_repo} scored {os_score}/10 on OpenSSF "
                        f"Scorecard (policy minimum: {min_openssf}/10), indicating elevated supply-chain maintainer risk."
                    ),
                    cvss_score=0.0,
                    severity="Medium",
                    epss_probability=0.0,
                    epss_percentile=0.0,
                    cisa_kev=False,
                    fixed_version="Evaluate actively maintained alternative or vendor fork",
                    license_id=comp.license_id,
                    openssf_score=os_score,
                    is_transitive=comp.is_transitive,
                    introduced_by=list(comp.introduced_by),
                )
                findings.append(score_vulnerability_finding(finding, policy))

    return findings


def should_register_finding(finding: VulnerabilityFinding, policy: dict[str, Any]) -> bool:
    """Determine if a finding breaches risk appetite triggers and belongs in `/risk-register/`."""
    triggers = policy["risk_register_triggers"]
    if finding.finding_type in {"License Violation", "Maintainer Health"}:
        return True
    if triggers.get("always_register_cisa_kev", True) and finding.cisa_kev:
        return True
    if finding.cvss_score >= float(triggers.get("min_cvss_score", 7.0)):
        return True
    if finding.epss_probability >= float(triggers.get("min_epss_probability", 0.25)):
        return True
    return False


def _entry_from_yaml(raw: dict[str, Any]) -> RiskRegisterEntry:
    return RiskRegisterEntry(
        risk_id=str(raw["risk_id"]),
        finding_key=str(raw["finding_key"]),
        title=str(raw["title"]),
        category=str(raw.get("category", "Supply Chain Vulnerability")),
        repository=str(raw["repository"]),
        cve_id=str(raw["cve_id"]),
        affected_component=str(raw["affected_component"]),
        ecosystem=str(raw.get("ecosystem", "Unknown")),
        fixed_version=raw.get("fixed_version"),
        cvss_score=float(raw.get("cvss_score", 0.0)),
        epss_probability=float(raw.get("epss_probability", 0.0)),
        cisa_kev=bool(raw.get("cisa_kev", False)),
        openssf_score=(
            float(raw["openssf_score"])
            if raw.get("openssf_score") is not None
            else None
        ),
        inherent_risk_score=float(raw.get("inherent_risk_score", 0.0)),
        residual_risk_score=float(raw.get("residual_risk_score", 0.0)),
        inherent_likelihood=int(raw.get("inherent_likelihood", 3)),
        inherent_impact=int(raw.get("inherent_impact", 3)),
        residual_likelihood=int(raw.get("residual_likelihood", 3)),
        residual_impact=int(raw.get("residual_impact", 3)),
        risk_tier=str(raw.get("risk_tier", "Medium")),
        status=str(raw.get("status", "Open")),
        risk_owner=str(raw.get("risk_owner", "appsec-team")),
        detected_date=str(raw.get("detected_date", "")),
        sla_due_date=str(raw.get("sla_due_date", "")),
        last_scanned_date=str(raw.get("last_scanned_date", "")),
        compensating_controls=list(raw.get("compensating_controls") or []),
        business_justification=raw.get("business_justification"),
        approved_by=raw.get("approved_by"),
        pr_reference=raw.get("pr_reference"),
        expiration_date=raw.get("expiration_date"),
        audit_log=list(raw.get("audit_log") or []),
    )


def load_risk_register(
    register_dir: str | Path, *, include_historical: bool = True
) -> list[RiskRegisterEntry]:
    """Load `/risk-register/RISK-*.yaml` and optionally `/risk-register/historical/HIST-*.yaml`."""
    reg_path = Path(register_dir)
    if not reg_path.exists():
        return []

    entries: list[RiskRegisterEntry] = []
    for yml_file in sorted(reg_path.glob("RISK-*.yaml")):
        entries.append(_entry_from_yaml(load_yaml_file(yml_file)))

    if include_historical:
        hist_dir = reg_path / "historical"
        if hist_dir.exists():
            for yml_file in sorted(hist_dir.glob("*.yaml")):
                entries.append(_entry_from_yaml(load_yaml_file(yml_file)))
    return entries


def _parse_iso_date(value: str | None) -> date | None:
    if not value:
        return None
    try:
        return datetime.strptime(str(value)[:10], "%Y-%m-%d").date()
    except ValueError:
        return None


def _compute_residual(entry: RiskRegisterEntry) -> None:
    """Calculate residual risk score & 5x5 matrix coordinates from status & compensating controls."""
    if entry.status == "Mitigated":
        entry.residual_risk_score = 0.0
        entry.residual_likelihood = 1
        entry.residual_impact = 1
        return

    if entry.status == "Accepted":
        # PR-approved acceptance with compensating controls lowers likelihood & residual score
        control_discount = 0.45 if entry.compensating_controls else 0.25
        entry.residual_risk_score = round(entry.inherent_risk_score * (1.0 - control_discount), 1)
        entry.residual_likelihood = max(1, entry.inherent_likelihood - (2 if entry.compensating_controls else 1))
        entry.residual_impact = max(1, entry.inherent_impact - (1 if len(entry.compensating_controls) >= 2 else 0))
        return

    # Open risk with optional partial compensating controls
    if entry.compensating_controls:
        entry.residual_risk_score = round(entry.inherent_risk_score * 0.85, 1)
        entry.residual_likelihood = max(1, entry.inherent_likelihood - 1)
        entry.residual_impact = entry.inherent_impact
    else:
        entry.residual_risk_score = entry.inherent_risk_score
        entry.residual_likelihood = entry.inherent_likelihood
        entry.residual_impact = entry.inherent_impact


def _next_risk_id(existing_ids: set[str], year: int) -> str:
    prefix = f"RISK-{year}-"
    max_num = 0
    for rid in existing_ids:
        m = re.match(rf"^{re.escape(prefix)}(\d+)$", rid)
        if m:
            max_num = max(max_num, int(m.group(1)))
    return f"{prefix}{max_num + 1:03d}"


def sync_risk_register_files(
    register_dir: str | Path,
    findings: list[VulnerabilityFinding],
    scanned_repositories: set[str],
    policy: dict[str, Any],
    *,
    today: date | None = None,
    write_files: bool = True,
) -> tuple[list[RiskRegisterEntry], dict[str, int]]:
    """Reconcile scan findings against `/risk-register/RISK-*.yaml` files (GitOps loop)."""
    today_dt = today or datetime.now(timezone.utc).date()
    today_str = today_dt.strftime("%Y-%m-%d")
    sla_map: dict[str, int] = policy["sla_days_by_tier"]

    existing = load_risk_register(register_dir, include_historical=False)
    by_key: dict[str, RiskRegisterEntry] = {e.finding_key: e for e in existing}
    existing_ids: set[str] = {e.risk_id for e in existing}

    stats = {"created": 0, "updated": 0, "reopened_expired": 0, "auto_mitigated": 0}
    active_keys: set[str] = set()

    # 1. Process findings breaching register policy triggers
    for f in findings:
        if not should_register_finding(f, policy):
            continue
        active_keys.add(f.finding_key)

        category_label = {
            "Vulnerability": "Supply Chain Vulnerability",
            "License Violation": "License Compliance",
            "Maintainer Health": "Maintainer Health",
        }.get(f.finding_type, f.finding_type)

        if f.finding_key in by_key:
            entry = by_key[f.finding_key]
            entry.title = f.title
            entry.affected_component = f"{f.component_name}@{f.component_version}"
            entry.fixed_version = f.fixed_version
            entry.cvss_score = f.cvss_score
            entry.epss_probability = f.epss_probability
            entry.cisa_kev = f.cisa_kev
            entry.openssf_score = f.openssf_score
            entry.inherent_risk_score = f.inherent_risk_score
            entry.inherent_likelihood = f.inherent_likelihood
            entry.inherent_impact = f.inherent_impact
            entry.risk_tier = f.risk_tier
            entry.last_scanned_date = today_str

            # Enforce risk acceptance expiration automatically
            if entry.status == "Accepted":
                exp_dt = _parse_iso_date(entry.expiration_date)
                if exp_dt is not None and exp_dt < today_dt:
                    entry.status = "Open"
                    sla_days = int(sla_map.get(entry.risk_tier, 30))
                    entry.sla_due_date = (today_dt + timedelta(days=sla_days)).strftime("%Y-%m-%d")
                    entry.audit_log.append(
                        {
                            "date": today_str,
                            "actor": "ci-risk-pipeline",
                            "action": "AUTO_REOPENED",
                            "note": f"Risk acceptance expired on {entry.expiration_date}; reopened for remediation.",
                        }
                    )
                    stats["reopened_expired"] += 1
            elif entry.status == "Mitigated":
                entry.status = "Open"
                sla_days = int(sla_map.get(entry.risk_tier, 30))
                entry.sla_due_date = (today_dt + timedelta(days=sla_days)).strftime("%Y-%m-%d")
                entry.audit_log.append(
                    {
                        "date": today_str,
                        "actor": "ci-risk-pipeline",
                        "action": "REOPENED_REGRESSION",
                        "note": f"Vulnerable component {entry.affected_component} re-detected in SBOM scan.",
                    }
                )
            _compute_residual(entry)
            stats["updated"] += 1
        else:
            risk_id = _next_risk_id(existing_ids, today_dt.year)
            existing_ids.add(risk_id)
            sla_days = int(sla_map.get(f.risk_tier, 30))
            due_str = (today_dt + timedelta(days=sla_days)).strftime("%Y-%m-%d")
            owner = "legal-oss-governance" if f.finding_type == "License Violation" else f"{f.repository}-maintainers"

            entry = RiskRegisterEntry(
                risk_id=risk_id,
                finding_key=f.finding_key,
                title=f.title,
                category=category_label,
                repository=f.repository,
                cve_id=f.cve_id,
                affected_component=f"{f.component_name}@{f.component_version}",
                ecosystem=f.ecosystem,
                fixed_version=f.fixed_version,
                cvss_score=f.cvss_score,
                epss_probability=f.epss_probability,
                cisa_kev=f.cisa_kev,
                openssf_score=f.openssf_score,
                inherent_risk_score=f.inherent_risk_score,
                residual_risk_score=f.inherent_risk_score,
                inherent_likelihood=f.inherent_likelihood,
                inherent_impact=f.inherent_impact,
                residual_likelihood=f.inherent_likelihood,
                residual_impact=f.inherent_impact,
                risk_tier=f.risk_tier,
                status="Open",
                risk_owner=owner,
                detected_date=today_str,
                sla_due_date=due_str,
                last_scanned_date=today_str,
                audit_log=[
                    {
                        "date": today_str,
                        "actor": "ci-risk-pipeline",
                        "action": "CREATED",
                        "note": (
                            f"Auto-opened from SBOM scan (CVSS {f.cvss_score}, "
                            f"EPSS {f.epss_probability * 100:.1f}%, KEV={f.cisa_kev})."
                        ),
                    }
                ],
            )
            _compute_residual(entry)
            by_key[f.finding_key] = entry
            stats["created"] += 1

    # 2. Check existing entries in scanned repos that were patched / removed -> auto-mitigate!
    for entry in by_key.values():
        if entry.repository not in scanned_repositories:
            # Still check expiration for Accepted entries on unscanned repos
            if entry.status == "Accepted":
                exp_dt = _parse_iso_date(entry.expiration_date)
                if exp_dt is not None and exp_dt < today_dt:
                    entry.status = "Open"
                    entry.audit_log.append(
                        {
                            "date": today_str,
                            "actor": "ci-risk-pipeline",
                            "action": "AUTO_REOPENED",
                            "note": f"Risk acceptance expired on {entry.expiration_date}.",
                        }
                    )
                    _compute_residual(entry)
                    stats["reopened_expired"] += 1
            continue

        if entry.finding_key not in active_keys and entry.status in {"Open", "Accepted"}:
            entry.status = "Mitigated"
            entry.last_scanned_date = today_str
            entry.audit_log.append(
                {
                    "date": today_str,
                    "actor": "ci-risk-pipeline",
                    "action": "AUTO_MITIGATED",
                    "note": "Finding no longer present in latest SBOM scan (patched or dependency removed).",
                }
            )
            _compute_residual(entry)
            stats["auto_mitigated"] += 1

    live_entries = sorted(by_key.values(), key=lambda e: e.risk_id)
    reg_path = Path(register_dir)
    hist_dir = reg_path / "historical"
    historical_files = sorted(hist_dir.glob("*.yaml")) if hist_dir.exists() else []
    historical_entries = [_entry_from_yaml(load_yaml_file(p)) for p in historical_files]

    if write_files:
        reg_path.mkdir(parents=True, exist_ok=True)
        for entry in live_entries:
            save_yaml_file(
                reg_path / f"{entry.risk_id}.yaml",
                entry.to_dict(),
                header_comment=YAML_HEADER,
            )
        manifest_paths = [f"{e.risk_id}.yaml" for e in live_entries] + [
            f"historical/{p.name}" for p in historical_files
        ]
        (reg_path / "manifest.json").write_text(
            json.dumps(manifest_paths, indent=2),
            encoding="utf-8",
        )

    return live_entries + historical_entries, stats


def evaluate_application_gate(
    repository: str,
    sbom_path: str,
    components: list[SbomComponent],
    repo_entries: list[RiskRegisterEntry],
    openssf_by_repo: dict[str, OpenSsfHealth],
    policy: dict[str, Any],
) -> AppRiskReport:
    """Calculate dynamic application risk score (0-100) and PASS/BLOCK deployment gate."""
    gate_cfg = policy["deployment_gate"]
    max_score = float(gate_cfg["max_application_risk_score"])

    open_entries = [e for e in repo_entries if e.status == "Open"]
    accepted_entries = [e for e in repo_entries if e.status == "Accepted"]
    mitigated_entries = [e for e in repo_entries if e.status == "Mitigated"]

    kev_open = sum(1 for e in open_entries if e.cisa_kev)
    crit_open = sum(1 for e in open_entries if e.risk_tier == "Critical")
    lic_open = sum(1 for e in open_entries if e.category == "License Compliance")

    # Dynamic Application Risk Score (0-100, higher = more risk):
    # Driven by worst active residual risk (70%) + cumulative risk density across open/accepted risks (30%)
    active_entries = open_entries + accepted_entries
    if not active_entries:
        app_score = 0.0
    else:
        peak_residual = max(e.residual_risk_score for e in active_entries)
        density_bonus = min(30.0, sum(e.residual_risk_score * 0.08 for e in open_entries))
        app_score = min(100.0, round(peak_residual * 0.72 + density_bonus, 1))

    gate_reasons: list[str] = []
    if app_score > max_score:
        gate_reasons.append(
            f"Application Risk Score {app_score:.1f} exceeds policy maximum ({max_score:.1f})."
        )
    if gate_cfg.get("block_on_unaccepted_cisa_kev", True) and kev_open > 0:
        gate_reasons.append(f"{kev_open} unaccepted CISA KEV actively exploited vulnerability(ies).")
    if crit_open >= int(gate_cfg.get("block_on_critical_open_count", 1)):
        gate_reasons.append(f"{crit_open} open Critical risk(s) exceed policy limit.")
    if gate_cfg.get("block_on_restricted_license", True) and lic_open > 0:
        gate_reasons.append(f"{lic_open} unaccepted restricted OSS license violation(s).")

    decision = "BLOCK" if gate_reasons else "PASS"
    direct_count = sum(1 for c in components if not c.is_transitive)
    transitive_count = sum(1 for c in components if c.is_transitive)

    return AppRiskReport(
        repository=repository,
        sbom_path=sbom_path,
        scanned_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        total_components=len(components),
        direct_components=direct_count,
        transitive_components=transitive_count,
        total_findings=len(repo_entries),
        open_risks=len(open_entries),
        accepted_risks=len(accepted_entries),
        mitigated_risks=len(mitigated_entries),
        cisa_kev_open_count=kev_open,
        critical_open_count=crit_open,
        restricted_license_count=lic_open,
        application_risk_score=app_score,
        policy_max_score=max_score,
        deployment_gate=decision,
        gate_reasons=gate_reasons,
        components=[c.to_dict() for c in components],
        openssf_health={k: v.to_dict() for k, v in openssf_by_repo.items()},
    )
