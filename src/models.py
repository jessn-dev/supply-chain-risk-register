"""Domain models for the Supply Chain Risk Pipeline & Live Risk Register as Code."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class SbomComponent:
    """Normalized software component parsed from a CycloneDX / SPDX SBOM or lockfile."""

    bom_ref: str
    repository: str
    name: str
    version: str
    ecosystem: str  # npm | Maven | PyPI | Go | Unknown
    purl: str
    license_id: str
    github_repo: str | None = None  # e.g., "lodash/lodash"
    is_transitive: bool = False
    introduced_by: list[str] = field(default_factory=list)
    depends_on: list[str] = field(default_factory=list)

    @property
    def display_name(self) -> str:
        return f"{self.name}@{self.version}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class OpenSsfHealth:
    """Upstream maintainer supply-chain health from OpenSSF Scorecard API."""

    github_repo: str
    score: float | None  # 0.0 - 10.0
    date: str = ""
    checks: dict[str, int] = field(default_factory=dict)  # e.g., Branch-Protection, Code-Review, Maintained

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VulnerabilityFinding:
    """Enriched supply-chain finding (CVE, license violation, or maintainer health risk)."""

    finding_key: str  # Unique deterministic key, e.g., "owasp-juice-shop::lodash::CVE-2021-23337"
    finding_type: str  # "Vulnerability" | "License Violation" | "Maintainer Health"
    repository: str
    component_name: str
    component_version: str
    ecosystem: str
    purl: str
    cve_id: str  # CVE-XXXX-XXXX, GHSA-..., LICENSE-..., or OPENSSF-...
    advisory_id: str
    title: str
    summary: str
    cvss_score: float
    severity: str  # Critical | High | Medium | Low
    epss_probability: float  # 0.0 - 1.0
    epss_percentile: float  # 0.0 - 1.0
    cisa_kev: bool
    fixed_version: str | None
    license_id: str
    openssf_score: float | None
    is_transitive: bool
    introduced_by: list[str] = field(default_factory=list)
    inherent_risk_score: float = 0.0  # 0 - 100
    inherent_likelihood: int = 1  # 1 - 5
    inherent_impact: int = 1  # 1 - 5
    risk_tier: str = "Low"  # Critical | High | Medium | Low

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RiskRegisterEntry:
    """Git-tracked Risk Register record stored in `/risk-register/RISK-YYYY-NNN.yaml`."""

    risk_id: str
    finding_key: str
    title: str
    category: str  # Supply Chain Vulnerability | License Compliance | Maintainer Health
    repository: str
    cve_id: str
    affected_component: str
    ecosystem: str
    fixed_version: str | None
    cvss_score: float
    epss_probability: float
    cisa_kev: bool
    openssf_score: float | None
    inherent_risk_score: float  # 0 - 100
    residual_risk_score: float  # 0 - 100
    inherent_likelihood: int  # 1 - 5
    inherent_impact: int  # 1 - 5
    residual_likelihood: int  # 1 - 5
    residual_impact: int  # 1 - 5
    risk_tier: str  # Critical | High | Medium | Low
    status: str  # Open | Accepted | Mitigated
    risk_owner: str
    detected_date: str  # YYYY-MM-DD
    sla_due_date: str  # YYYY-MM-DD
    last_scanned_date: str  # YYYY-MM-DD
    compensating_controls: list[str] = field(default_factory=list)
    business_justification: str | None = None
    approved_by: str | None = None
    pr_reference: str | None = None
    expiration_date: str | None = None
    audit_log: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AppRiskReport:
    """Application-level risk summary & deployment policy gate verdict."""

    repository: str
    sbom_path: str
    scanned_at: str
    total_components: int
    direct_components: int
    transitive_components: int
    total_findings: int
    open_risks: int
    accepted_risks: int
    mitigated_risks: int
    cisa_kev_open_count: int
    critical_open_count: int
    restricted_license_count: int
    application_risk_score: float  # 0 - 100 (higher = higher risk)
    policy_max_score: float
    deployment_gate: str  # PASS | BLOCK
    gate_reasons: list[str] = field(default_factory=list)
    components: list[dict[str, Any]] = field(default_factory=list)
    openssf_health: dict[str, dict[str, Any]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
