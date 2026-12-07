"""Live public supply-chain threat intelligence clients (zero external dependencies).

Integrated free/public APIs (no API keys required):
  1. OSV.dev API            - https://api.osv.dev/v1/querybatch & /v1/vulns/{id}
  2. FIRST.org EPSS API     - https://api.first.org/data/v1/epss
  3. CISA KEV Catalog       - https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  4. OpenSSF Scorecard API  - https://api.securityscorecards.dev/projects/github.com/{owner}/{repo}
"""

from __future__ import annotations

import json
import logging
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .models import OpenSsfHealth, SbomComponent

LOGGER = logging.getLogger(__name__)

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OPENSSF_URL = "https://api.securityscorecards.dev/projects/github.com"
USER_AGENT = "SupplyChainRiskRegister/1.0"

SEVERITY_DEFAULT_CVSS = {
    "CRITICAL": 9.5,
    "HIGH": 7.8,
    "MODERATE": 5.5,
    "MEDIUM": 5.5,
    "LOW": 3.1,
}

KEY_SCORECARD_CHECKS = (
    "Branch-Protection",
    "Code-Review",
    "Maintained",
    "Vulnerabilities",
    "Signed-Releases",
    "Dependency-Update-Tool",
)


def _cvss_from_osv_detail(detail: dict[str, Any]) -> tuple[float, str]:
    """Extract numeric CVSS score and severity label from an OSV vulnerability object."""
    db_sev = str(detail.get("database_specific", {}).get("severity", "")).upper()
    score = 0.0

    for sev in detail.get("severity", []) or []:
        raw_score = str(sev.get("score", ""))
        # Direct float string if provided
        try:
            score = max(score, float(raw_score))
            continue
        except ValueError:
            pass
        # CVSS vector string heuristic when numeric score isn't precomputed
        if "AV:N" in raw_score and "C:H/I:H/A:H" in raw_score:
            score = max(score, 9.8 if "PR:N" in raw_score else 8.8)
        elif "AV:N" in raw_score and ("C:H" in raw_score or "I:H" in raw_score or "A:H" in raw_score):
            score = max(score, 7.5)
        elif raw_score.startswith("CVSS:"):
            score = max(score, 6.5)

    if score <= 0.0:
        score = SEVERITY_DEFAULT_CVSS.get(db_sev, 5.5)

    if score >= 9.0 or db_sev == "CRITICAL":
        sev_label = "Critical"
    elif score >= 7.0 or db_sev == "HIGH":
        sev_label = "High"
    elif score >= 4.0 or db_sev in {"MODERATE", "MEDIUM"}:
        sev_label = "Medium"
    else:
        sev_label = "Low"
    return round(score, 1), sev_label


def _fixed_version_from_osv(detail: dict[str, Any], pkg_name: str) -> str | None:
    for aff in detail.get("affected", []) or []:
        aff_name = str(aff.get("package", {}).get("name", ""))
        if aff_name and aff_name.lower() != pkg_name.lower():
            continue
        for rng in aff.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if ev.get("fixed"):
                    return str(ev["fixed"])
    return None


def _cve_alias_from_osv(detail: dict[str, Any]) -> str:
    vuln_id = str(detail.get("id", ""))
    if vuln_id.startswith("CVE-"):
        return vuln_id
    for alias in detail.get("aliases", []) or []:
        if str(alias).startswith("CVE-"):
            return str(alias)
    return vuln_id


class SupplyChainIntelClient:
    """Enriches SBOM components with OSV.dev, FIRST.org EPSS, CISA KEV, and OpenSSF Scorecard."""

    def __init__(
        self,
        *,
        offline: bool = False,
        fallback_to_offline: bool = False,
        offline_snapshot_path: str | Path | None = None,
        timeout_seconds: int = 12,
        max_osv_details_per_pkg: int = 4,
    ) -> None:
        self.offline = offline
        self.fallback_to_offline = fallback_to_offline
        self.timeout_seconds = timeout_seconds
        self.max_osv_details_per_pkg = max_osv_details_per_pkg
        self.offline_snapshot_path = Path(offline_snapshot_path) if offline_snapshot_path else None

        self._kev_set: set[str] | None = None
        self._scorecard_cache: dict[str, OpenSsfHealth] = {}
        self._snapshot: dict[str, Any] = {}
        self.errors: list[str] = []

        if self.offline or self.fallback_to_offline:
            self._load_snapshot()

    def _load_snapshot(self) -> None:
        if self.offline_snapshot_path and self.offline_snapshot_path.exists():
            self._snapshot = json.loads(self.offline_snapshot_path.read_text(encoding="utf-8"))

    def _http_json(
        self, url: str, *, payload: dict[str, Any] | None = None
    ) -> Any:
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        data = None
        method = "GET"
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
            method = "POST"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
            return json.loads(resp.read().decode("utf-8"))

    # ------------------------------------------------------------------
    # 1. OSV.dev Batch Vulnerability Query
    # ------------------------------------------------------------------
    def query_osv_batch(
        self, components: list[SbomComponent]
    ) -> dict[str, list[dict[str, Any]]]:
        """Return raw vulnerability records keyed by `component.bom_ref`."""
        if self.offline:
            snap_vulns = self._snapshot.get("osv_vulns", {})
            return {c.bom_ref: list(snap_vulns.get(c.display_name, [])) for c in components}

        queries = [
            {
                "package": {"name": c.name, "ecosystem": c.ecosystem},
                "version": c.version,
            }
            for c in components
        ]
        if not queries:
            return {}

        try:
            batch_resp = self._http_json(OSV_BATCH_URL, payload={"queries": queries})
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            msg = f"OSV.dev querybatch failed: {exc}"
            LOGGER.warning("%s", msg)
            self.errors.append(msg)
            if self.fallback_to_offline:
                snap_vulns = self._snapshot.get("osv_vulns", {})
                return {c.bom_ref: list(snap_vulns.get(c.display_name, [])) for c in components}
            return {c.bom_ref: [] for c in components}

        results_list = batch_resp.get("results", []) or []
        by_ref: dict[str, list[dict[str, Any]]] = {}

        for comp, res in zip(components, results_list):
            vulns_stub = (res.get("vulns") or [])[: self.max_osv_details_per_pkg]
            enriched: dict[str, dict[str, Any]] = {}
            for stub in vulns_stub:
                advisory_id = str(stub.get("id", ""))
                if not advisory_id:
                    continue
                try:
                    detail = self._http_json(f"{OSV_VULN_URL}/{urllib.parse.quote(advisory_id)}")
                except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
                    continue
                cve_id = _cve_alias_from_osv(detail)
                cvss_score, sev_label = _cvss_from_osv_detail(detail)
                fixed = _fixed_version_from_osv(detail, comp.name)
                summary = str(detail.get("summary") or detail.get("details") or "")[:240]

                # Deduplicate multiple advisories referencing the same CVE ID
                existing = enriched.get(cve_id)
                if not existing or cvss_score > existing["cvss_score"]:
                    enriched[cve_id] = {
                        "advisory_id": advisory_id,
                        "cve_id": cve_id,
                        "cvss_score": cvss_score,
                        "severity": sev_label,
                        "summary": summary,
                        "fixed_version": fixed,
                    }
            by_ref[comp.bom_ref] = list(enriched.values())
        return by_ref

    # ------------------------------------------------------------------
    # 2. FIRST.org EPSS Batch Query
    # ------------------------------------------------------------------
    def query_epss_batch(self, cve_ids: list[str]) -> dict[str, tuple[float, float]]:
        """Return `{cve_id: (epss_probability, percentile)}` for a batch of CVE IDs."""
        valid_cves = sorted({c for c in cve_ids if re.match(r"^CVE-\d{4}-\d+$", c)})
        if not valid_cves:
            return {}

        if self.offline:
            snap = self._snapshot.get("epss", {})
            return {
                c: (float(snap[c]["epss"]), float(snap[c]["percentile"]))
                for c in valid_cves
                if c in snap
            }

        out: dict[str, tuple[float, float]] = {}
        # FIRST.org accepts up to 100 CVEs per call
        for i in range(0, len(valid_cves), 50):
            chunk = valid_cves[i : i + 50]
            q = urllib.parse.urlencode({"cve": ",".join(chunk)})
            try:
                payload = self._http_json(f"{EPSS_API_URL}?{q}")
                for row in payload.get("data", []) or []:
                    cid = str(row.get("cve", "")).upper()
                    out[cid] = (float(row.get("epss", 0.0)), float(row.get("percentile", 0.0)))
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
                msg = f"FIRST.org EPSS batch error: {exc}"
                LOGGER.warning("%s", msg)
                self.errors.append(msg)
                if self.fallback_to_offline:
                    snap = self._snapshot.get("epss", {})
                    for c in chunk:
                        if c in snap:
                            out[c] = (float(snap[c]["epss"]), float(snap[c]["percentile"]))
        return out

    # ------------------------------------------------------------------
    # 3. CISA KEV Catalog (Cached)
    # ------------------------------------------------------------------
    def get_cisa_kev_set(self) -> set[str]:
        """Return the full set of CVE IDs currently in CISA's KEV catalog."""
        if self._kev_set is not None:
            return self._kev_set

        if self.offline:
            self._kev_set = set(self._snapshot.get("cisa_kev", []))
            return self._kev_set

        try:
            payload = self._http_json(CISA_KEV_URL)
            self._kev_set = {
                str(v.get("cveID", "")).upper()
                for v in payload.get("vulnerabilities", []) or []
                if v.get("cveID")
            }
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            msg = f"CISA KEV fetch error: {exc}"
            LOGGER.warning("%s", msg)
            self.errors.append(msg)
            self._kev_set = set(self._snapshot.get("cisa_kev", [])) if self.fallback_to_offline else set()
        return self._kev_set

    # ------------------------------------------------------------------
    # 4. OpenSSF Scorecard API
    # ------------------------------------------------------------------
    def query_openssf_scorecard(self, github_repo: str) -> OpenSsfHealth:
        """Fetch upstream supply-chain health score (0-10) from OpenSSF Scorecard API."""
        repo_key = github_repo.strip().strip("/")
        if repo_key in self._scorecard_cache:
            return self._scorecard_cache[repo_key]

        if self.offline:
            snap = self._snapshot.get("openssf", {}).get(repo_key)
            health = (
                OpenSsfHealth(
                    github_repo=repo_key,
                    score=float(snap["score"]) if snap.get("score") is not None else None,
                    date=str(snap.get("date", "")),
                    checks=dict(snap.get("checks", {})),
                )
                if snap
                else OpenSsfHealth(github_repo=repo_key, score=None)
            )
            self._scorecard_cache[repo_key] = health
            return health

        url = f"{OPENSSF_URL}/{repo_key}"
        try:
            payload = self._http_json(url)
            checks_map = {
                str(ch.get("name")): int(ch.get("score", -1))
                for ch in payload.get("checks", []) or []
                if str(ch.get("name")) in KEY_SCORECARD_CHECKS
            }
            health = OpenSsfHealth(
                github_repo=repo_key,
                score=round(float(payload.get("score", 0.0)), 1),
                date=str(payload.get("date", ""))[:10],
                checks=checks_map,
            )
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            LOGGER.debug("OpenSSF Scorecard unavailable for %s: %s", repo_key, exc)
            snap = self._snapshot.get("openssf", {}).get(repo_key) if self.fallback_to_offline else None
            health = (
                OpenSsfHealth(
                    github_repo=repo_key,
                    score=float(snap["score"]) if snap.get("score") is not None else None,
                    date=str(snap.get("date", "")),
                    checks=dict(snap.get("checks", {})),
                )
                if snap
                else OpenSsfHealth(github_repo=repo_key, score=None)
            )

        self._scorecard_cache[repo_key] = health
        return health
