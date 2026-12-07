"""Parsers for CycloneDX SBOMs (Syft), Grype reports, npm package.json, Maven pom.xml, and requirements.txt."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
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
SEMVER_EXTRACT_RE = re.compile(r"(\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9_.-]+)?)")

# Well-known upstream GitHub repositories for OpenSSF Scorecard enrichment when manifests omit VCS URLs
KNOWN_GITHUB_REPOS: dict[str, str] = {
    "express": "expressjs/express",
    "lodash": "lodash/lodash",
    "jsonwebtoken": "auth0/node-jsonwebtoken",
    "express-jwt": "auth0/express-jwt",
    "axios": "axios/axios",
    "sanitize-html": "apostrophecms/sanitize-html",
    "sequelize": "sequelize/sequelize",
    "socket.io": "socketio/socket.io",
    "helmet": "helmetjs/helmet",
    "cors": "expressjs/cors",
    "multer": "expressjs/multer",
    "vm2": "patriksimek/vm2",
    "marsdb": "c58/marsdb",
    "org.apache.logging.log4j:log4j-core": "apache/logging-log4j2",
    "org.springframework:spring-beans": "spring-projects/spring-framework",
    "org.springframework.boot:spring-boot-starter-web": "spring-projects/spring-boot",
    "org.apache.commons:commons-text": "apache/commons-text",
    "com.fasterxml.jackson.core:jackson-databind": "FasterXML/jackson-databind",
    "org.slf4j:slf4j-api": "qos-ch/slf4j",
    "requests": "psf/requests",
    "urllib3": "urllib3/urllib3",
    "django": "django/django",
    "pillow": "python-pillow/Pillow",
    "cryptography": "pyca/cryptography",
    "pyyaml": "yaml/pyyaml",
    "jinja2": "pallets/jinja",
}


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
        full_name = f"{group}:{name}" if (ecosystem == "Maven" and group) else name
        bom_ref = str(comp.get("bom-ref") or purl or f"{full_name}@{version}")
        ref_to_display[bom_ref] = f"{full_name}@{version}"

        gh_repo = _extract_github_repo(comp.get("externalReferences")) or KNOWN_GITHUB_REPOS.get(
            full_name.lower()
        ) or KNOWN_GITHUB_REPOS.get(full_name)

        components.append(
            SbomComponent(
                bom_ref=bom_ref,
                repository=repo_name,
                name=full_name,
                version=version,
                ecosystem=ecosystem,
                purl=purl or f"pkg:{ecosystem.lower()}/{full_name}@{version}",
                license_id=_extract_license(comp.get("licenses")),
                github_repo=gh_repo,
                is_transitive=(bool(direct_refs) and bom_ref not in direct_refs),
                depends_on=depends_on_map.get(bom_ref, []),
            )
        )

    for comp in components:
        parent_refs = parents_map.get(comp.bom_ref, [])
        comp.introduced_by = [ref_to_display.get(p, p) for p in parent_refs]

    return repo_name, components


def parse_npm_package_json(pkg_path: str | Path, *, max_components: int = 40) -> tuple[str, list[SbomComponent]]:
    """Parse a real npm package.json manifest (e.g., OWASP Juice Shop v15.0.0)."""
    path = Path(pkg_path)
    payload = json.loads(path.read_text(encoding="utf-8"))
    repo_name = path.parent.name if path.parent.name != "targets" else str(payload.get("name", "npm-app"))
    deps = payload.get("dependencies") or {}

    components: list[SbomComponent] = []
    for pkg_name, raw_ver in list(deps.items())[:max_components]:
        match = SEMVER_EXTRACT_RE.search(str(raw_ver))
        if not match:
            continue
        ver = match.group(1)
        purl = f"pkg:npm/{pkg_name}@{ver}"
        components.append(
            SbomComponent(
                bom_ref=purl,
                repository=repo_name,
                name=pkg_name,
                version=ver,
                ecosystem="npm",
                purl=purl,
                license_id=str(payload.get("license", "MIT")),
                github_repo=KNOWN_GITHUB_REPOS.get(pkg_name.lower()),
                is_transitive=False,
            )
        )
    return repo_name, components


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def parse_maven_pom_xml(pom_path: str | Path, *, max_components: int = 35) -> tuple[str, list[SbomComponent]]:
    """Parse a real Maven pom.xml manifest (e.g., Apache Log4j 2.14.1, OWASP WebGoat)."""
    path = Path(pom_path)
    tree = ET.parse(path)
    root = tree.getroot()

    props: dict[str, str] = {}
    project_group = ""
    project_artifact = ""
    project_version = ""

    for child in root:
        tag = _strip_ns(child.tag)
        if tag == "groupId" and child.text:
            project_group = child.text.strip()
        elif tag == "artifactId" and child.text:
            project_artifact = child.text.strip()
        elif tag == "version" and child.text:
            project_version = child.text.strip()
        elif tag == "parent":
            for pchild in child:
                ptag = _strip_ns(pchild.tag)
                if ptag == "groupId" and pchild.text and not project_group:
                    project_group = pchild.text.strip()
                elif ptag == "version" and pchild.text and not project_version:
                    project_version = pchild.text.strip()
        elif tag == "properties":
            for prop in child:
                if prop.text:
                    props[_strip_ns(prop.tag)] = prop.text.strip()

    if project_version:
        props["project.version"] = project_version
    if project_group:
        props["project.groupId"] = project_group

    def _resolve(val: str) -> str:
        return re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1), m.group(0)), val).strip()

    repo_name = path.parent.name if path.parent.name != "targets" else (project_artifact or "maven-app")
    components: list[SbomComponent] = []
    seen: set[str] = set()

    # Include the project artifact itself if it is a library like log4j-core@2.14.1
    if project_group and project_artifact and project_version and "${" not in project_version:
        full_self = f"{project_group}:{project_artifact}"
        purl_self = f"pkg:maven/{project_group}/{project_artifact}@{project_version}"
        seen.add(purl_self)
        components.append(
            SbomComponent(
                bom_ref=purl_self,
                repository=repo_name,
                name=full_self,
                version=project_version,
                ecosystem="Maven",
                purl=purl_self,
                license_id="Apache-2.0",
                github_repo=KNOWN_GITHUB_REPOS.get(full_self),
                is_transitive=False,
            )
        )

    for elem in root.iter():
        if _strip_ns(elem.tag) != "dependency":
            continue
        if len(components) >= max_components:
            break
        grp = ""
        art = ""
        ver = ""
        scope = ""
        for sub in elem:
            stag = _strip_ns(sub.tag)
            if stag == "groupId" and sub.text:
                grp = _resolve(sub.text)
            elif stag == "artifactId" and sub.text:
                art = _resolve(sub.text)
            elif stag == "version" and sub.text:
                ver = _resolve(sub.text)
            elif stag == "scope" and sub.text:
                scope = sub.text.strip().lower()
        if scope == "test" or not grp or not art or not ver or "${" in ver:
            continue
        full_name = f"{grp}:{art}"
        purl = f"pkg:maven/{grp}/{art}@{ver}"
        if purl in seen:
            continue
        seen.add(purl)
        components.append(
            SbomComponent(
                bom_ref=purl,
                repository=repo_name,
                name=full_name,
                version=ver,
                ecosystem="Maven",
                purl=purl,
                license_id="Apache-2.0",
                github_repo=KNOWN_GITHUB_REPOS.get(full_name),
                is_transitive=False,
            )
        )

    return repo_name, components


def parse_requirements_txt(req_path: str | Path) -> tuple[str, list[SbomComponent]]:
    """Parse a pinned Python requirements.txt manifest."""
    path = Path(req_path)
    repo_name = path.parent.name if path.parent.name != "targets" else "python-service"
    components: list[SbomComponent] = []

    for line in path.read_text(encoding="utf-8").splitlines():
        cleaned = line.split("#", 1)[0].strip()
        if not cleaned or "==" not in cleaned:
            continue
        pkg, ver = [part.strip() for part in cleaned.split("==", 1)]
        if not pkg or not ver:
            continue
        purl = f"pkg:pypi/{pkg.lower()}@{ver}"
        components.append(
            SbomComponent(
                bom_ref=purl,
                repository=repo_name,
                name=pkg,
                version=ver,
                ecosystem="PyPI",
                purl=purl,
                license_id="Apache-2.0",
                github_repo=KNOWN_GITHUB_REPOS.get(pkg.lower()),
                is_transitive=False,
            )
        )
    return repo_name, components


def parse_target_manifest(target_path: str | Path) -> tuple[str, list[SbomComponent]]:
    """Auto-detect and parse CycloneDX SBOM, npm package.json, Maven pom.xml, or requirements.txt."""
    path = Path(target_path)
    name_lower = path.name.lower()
    if name_lower.endswith(".cdx.json") or name_lower.endswith("sbom.json"):
        return parse_cyclonedx_sbom(path)
    if name_lower == "package.json":
        return parse_npm_package_json(path)
    if name_lower == "pom.xml" or name_lower.endswith(".xml"):
        return parse_maven_pom_xml(path)
    if name_lower.endswith(".txt"):
        return parse_requirements_txt(path)
    return parse_cyclonedx_sbom(path)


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
