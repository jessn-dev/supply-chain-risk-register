"""Parsers for CycloneDX SBOMs (Syft output) and Grype vulnerability reports."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .models import SbomComponent

PURL_ECOSYSTEM_MAP = {
    "npm": "npm",
    "maven": "Maven",
    "pypi": "PyPI",
    "golang": "Go",
    "cargo": "crates.io",
    "nuget": "NuGet",
    "gem": "RubyGems",
}

GITHUB_URL_RE = re.compile(r"github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git|/.*|$)")


def _ecosystem_from_purl(purl: str) -> str:
    if not purl.startswith("pkg:"):
        return "Unknown"
    scheme = purl[4:].split("/", 1)[0].lower()
    return PURL_ECOSYSTEM_MAP.get(scheme, scheme)


def _extract_github_repo(external_refs: list[dict[str, Any]] | None) -> str | None:
    for ref in external_refs or []:
        url = str(ref.get("url", ""))
        match = GITHUB_URL_RE.search(url)
        if match:
            return match.group(1).rstrip("/")
    return None


def _extract_license(licenses: list[dict[str, Any]] | None) -> str:
    for item in licenses or []:
        lic = item.get("license") or {}
        if lic.get("id"):
            return str(lic["id"])
        if lic.get("name"):
            return str(lic["name"])
        if item.get("expression"):
            return str(item["expression"])
    return "UNKNOWN"


def parse_cyclonedx_sbom(sbom_path: str | Path) -> tuple[str, list[SbomComponent]]:
    """Parse a CycloneDX JSON SBOM (such as Syft output) into normalized SbomComponents."""
    path = Path(sbom_path)
    if not path.exists():
        raise FileNotFoundError(f"SBOM file not found: {path}")

    payload = json.loads(path.read_text(encoding="utf-8"))
    meta_comp = payload.get("metadata", {}).get("component", {}) or {}
    repo_name = str(meta_comp.get("name") or path.stem.replace(".cdx", ""))
    root_ref = str(meta_comp.get("bom-ref") or "")

    # Build dependency graph maps
    dep_entries = payload.get("dependencies", []) or []
    direct_refs: set[str] = set()
    depends_on_map: dict[str, list[str]] = {}
    parents_map: dict[str, list[str]] = {}

    for dep in dep_entries:
        ref = str(dep.get("ref", ""))
        children = [str(c) for c in (dep.get("dependsOn") or [])]
        depends_on_map[ref] = children
        if ref == root_ref:
            direct_refs.update(children)
        else:
            for child in children:
                parents_map.setdefault(child, []).append(ref)

    components: list[SbomComponent] = []
    ref_to_display: dict[str, str] = {}

    for comp in payload.get("components", []) or []:
        group = str(comp.get("group", "")).strip()
        name = str(comp.get("name", "")).strip()
        version = str(comp.get("version", "")).strip()
        if not name or not version:
            continue

        purl = str(comp.get("purl", "")).strip()
        ecosystem = _ecosystem_from_purl(purl)
        # OSV Maven queries expect "group:artifact"
        full_name = f"{group}:{name}" if (ecosystem == "Maven" and group) else name
        bom_ref = str(comp.get("bom-ref") or purl or f"{full_name}@{version}")
        ref_to_display[bom_ref] = f"{full_name}@{version}"

        components.append(
            SbomComponent(
                bom_ref=bom_ref,
                repository=repo_name,
                name=full_name,
                version=version,
                ecosystem=ecosystem,
                purl=purl or f"pkg:{ecosystem.lower()}/{full_name}@{version}",
                license_id=_extract_license(comp.get("licenses")),
                github_repo=_extract_github_repo(comp.get("externalReferences")),
                is_transitive=(bool(direct_refs) and bom_ref not in direct_refs),
                depends_on=depends_on_map.get(bom_ref, []),
            )
        )

    # Resolve human-readable parent names for transitive dependencies
    for comp in components:
        parent_refs = parents_map.get(comp.bom_ref, [])
        comp.introduced_by = [ref_to_display.get(p, p) for p in parent_refs]

    return repo_name, components


def parse_grype_report(grype_path: str | Path) -> dict[tuple[str, str], list[dict[str, Any]]]:
    """Parse an Anchore Grype JSON scan report keyed by (artifact_name, artifact_version)."""
    path = Path(grype_path)
    if not path.exists():
        raise FileNotFoundError(f"Grype report not found: {path}")

    payload = json.loads(path.read_text(encoding="utf-8"))
    by_pkg: dict[tuple[str, str], list[dict[str, Any]]] = {}

    for match in payload.get("matches", []) or []:
        vuln = match.get("vulnerability", {}) or {}
        artifact = match.get("artifact", {}) or {}
        pkg_name = str(artifact.get("name", "")).strip()
        pkg_ver = str(artifact.get("version", "")).strip()
        if not pkg_name or not pkg_ver:
            continue

        cvss_score = 0.0
        for cvss in vuln.get("cvss", []) or []:
            score = float(cvss.get("metrics", {}).get("baseScore", 0.0))
            cvss_score = max(cvss_score, score)

        fix_versions = vuln.get("fix", {}).get("versions") or []
        by_pkg.setdefault((pkg_name, pkg_ver), []).append(
            {
                "id": str(vuln.get("id", "")),
                "cve_id": str(vuln.get("id", "")),
                "severity": str(vuln.get("severity", "Medium")).title(),
                "cvss_score": cvss_score,
                "summary": str(vuln.get("description", ""))[:260],
                "fixed_version": str(fix_versions[0]) if fix_versions else None,
            }
        )
    return by_pkg
