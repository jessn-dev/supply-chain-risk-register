# Continuous Supply Chain Risk Pipeline & Live Risk Register as Code

**End-to-End DevSecOps Governance & GitOps Continuous Risk Management (CRM)** — automatically generating CycloneDX SBOMs (Syft), scanning dependencies (Grype + OSV.dev), enriching with **FIRST.org EPSS**, **CISA KEV**, and **OpenSSF Scorecard**, enforcing CI/CD deployment policy gates, and syncing a version-controlled YAML Risk Register (`/risk-register/RISK-*.yaml`) into dual live dashboards (Interactive Streamlit Explorer + Auto-Generated GitHub Pages Static Risk Register).

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](sync_risk_register.py)
[![Supply Chain Risk Pipeline](https://github.com/jessn-dev/supply-chain-risk-register/actions/workflows/supply-chain-risk-pipeline.yml/badge.svg)](https://github.com/jessn-dev/supply-chain-risk-register/actions/workflows/supply-chain-risk-pipeline.yml)
[![Interactive Streamlit Explorer](https://img.shields.io/badge/Live%20Explorer-Streamlit%20(Stlite%20Pages)-FF4B4B?logo=streamlit&logoColor=white)](https://jessn-dev.github.io/supply-chain-risk-register/)
[![Static Governance Report](https://img.shields.io/badge/GitHub%20Pages-Live%20Risk%20Register%20HTML-0EA5E9)](https://jessn-dev.github.io/supply-chain-risk-register/report.html)

> **Dual Live Links:** Explore the interactive Streamlit risk register & SLA expiration simulator at **[jessn-dev.github.io/supply-chain-risk-register](https://jessn-dev.github.io/supply-chain-risk-register/)**, or open the auto-generated Static HTML Governance Dashboard (5×5 Inherent vs. Residual Heatmaps, SLA Countdown, SBOM Tree & Audit Log) at **[jessn-dev.github.io/supply-chain-risk-register/report.html](https://jessn-dev.github.io/supply-chain-risk-register/report.html)**.

![Supply Chain Risk Pipeline & Live Risk Register — Interactive Demo](docs/dashboard_demo.gif)

| CI/CD Policy Gates & 5×5 Inherent vs. Residual Risk Heatmaps | Executive Escalation Queue (Overdue SLAs, Expired Waivers & KEVs) |
| :---: | :---: |
| ![5x5 Inherent vs Residual Risk Heatmaps](docs/supply_chain_5x5_heatmaps.png) | ![Executive Escalation Queue](docs/supply_chain_escalations.png) |

<details>
<summary><strong>📋 View Live Risk Register & SLA Countdown Table Screenshot</strong></summary>

![Live Risk Register Table](docs/supply_chain_register_table.png)

</details>

### The GitOps Continuous Risk Loop

```mermaid
flowchart LR
    A["Target SBOMs & CI/CD<br/>(Syft CycloneDX + Grype)"] --> B["Live Threat Enrichment<br/>(OSV.dev + EPSS + CISA KEV + OpenSSF)"]
    B --> C["sync_risk_register.py<br/>(Dynamic Risk Score + Policy Gate)"]
    C -->|"App Score > Policy or Open KEV"| D["Deployment Gate: BLOCK<br/>(Exit Code 2 in CI/CD)"]
    C -->|"Auto-Open / Auto-Reopen / Auto-Mitigate"| E["Git Risk Register<br/>(/risk-register/RISK-2026-*.yaml)"]
    F["Engineering PR Approval<br/>(status: Accepted + Expiration + Justification)"] -->|"Cryptographic Git Audit Trail"| E
    E --> G["Interactive Streamlit Explorer<br/>(SLA Expiration & Gate Simulator)"]
    E --> H["GitHub Pages Static HTML Report<br/>(Inherent vs Residual 5x5 Heatmaps)"]
```

---

## 1. Business Problem & Framework Alignment

### The Problem
Traditional risk registers are disconnected from engineering reality—spreadsheets go stale the moment a new transitive library is deployed, CVEs are triaged blindly by static CVSS labels without exploitation probability, and risk acceptances happen over informal Slack messages with zero expiration enforcement or audit trail.

By unifying a **Dependency & Software Supply Chain Risk Pipeline** with a **Live Risk Register as Code**, Git itself becomes the immutable system of record: CI automatically opens, updates, reopens, and closes YAML risk entries while engineering teams submit time-bound risk acceptances via Pull Request.

### Framework Mapping

| Pipeline & Register Capability | NIST CSF 2.0 / SSDF | SOC 2 Trust Services Criteria | ISO/IEC 27001:2022 |
| :--- | :--- | :--- | :--- |
| **Automated SBOM (Syft) & OpenSSF Scorecard health scoring** | `GV.SC-07`, `NIST SSDF PW.4` | `CC9.2` (Vendor & Third-Party Risk) | `A.5.21` (ICT Supply Chain Security) |
| **EPSS & CISA KEV risk prioritization** | `ID.RA-01`, `ID.RA-05` | `CC3.2` (Risk Identification & Analysis) | `A.8.8` (Management of Technical Vulnerabilities) |
| **Git-tracked YAML risk register & PR risk acceptance approvals** | `GV.RM-02`, `GV.PO-01` | `CC3.3`, `CC5.2` (Risk Acceptance & Governance) | `A.5.1`, `Clause 6.1.3` (Information Security Risk Treatment) |

---

## 2. Risk Scoring & SLA Policy Logic

All thresholds and weights are governed as code in [config/risk_policy.json](config/risk_policy.json).

### Dynamic Component Risk Formula (0–100, Higher = Higher Risk)

$$\text{Inherent Risk Score} = \min\!\Big(100,\; 0.40 \times (\text{CVSS} \times 10) + 0.30 \times (\text{EPSS} \times 100) + \text{KEV}_{\text{bonus}} + \text{OpenSSF}_{\text{penalty}}\Big)$$

- **Technical Severity (`40%`)**: Normalized CVSS v3 score (`0–100`) from OSV.dev / Grype.
- **Exploit Likelihood (`30%`)**: Live 30-day exploitation probability from **FIRST.org EPSS** (`api.first.org/data/v1/epss`).
- **Active Exploitation Escalation (`+25 pts`, floor `85.0`)**: Any CVE present in **CISA's KEV catalog** is automatically elevated to **Critical / Immediate Escalation**.
- **Upstream Maintainer Health (`up to +20 pts`)**: Pulled live from **OpenSSF Scorecard** (`api.securityscorecards.dev/projects/github.com/{owner}/{repo}`). Dependencies scoring below `4.5/10` are flagged for abandonment risk even with zero CVEs.
- **License Policy Violations**: Restricted copyleft licenses (`GPL-3.0`, `AGPL-3.0`, `SSPL-1.0`) automatically register as High compliance risks (`72.0`).

### Automated SLA Enforcement & Deployment Gate

| Risk Tier | Score Band | Remediation SLA | CI/CD Deployment Gate (`--enforce-policy-gate`) |
| :--- | :---: | :---: | :--- |
| **Critical** | `80 – 100` | **7 Days** | **BLOCKS deployment** (exit code `2`) on any unaccepted Critical or CISA KEV finding |
| **High** | `60 – 79.9` | **30 Days** | Blocks if Application Risk Score exceeds policy max (`65.0`) or restricted license is unaccepted |
| **Medium** | `35 – 59.9` | **60 Days** | Tracked in `/risk-register/`; contributes to cumulative application risk density |
| **Low** | `0 – 34.9` | **90 Days** | Advisory monitoring |

- **PR-Based Risk Acceptance:** Engineering opens a Pull Request setting `status: Accepted`, `business_justification`, `approved_by`, `pr_reference`, `compensating_controls`, and `expiration_date` inside `/risk-register/RISK-2026-XXX.yaml`. Compensating controls lower `residual_risk_score` and shift the risk down on the **Residual Risk Heatmap**.
- **Expired Acceptance Auto-Reopen:** If `today > expiration_date`, `sync_risk_register.py` automatically reverts `status: Open`, restores full residual risk, recalculates SLA due dates, and logs an `AUTO_REOPENED` audit event.
- **Auto-Mitigation:** When a dependency is patched and disappears from the latest SBOM scan, CI automatically transitions the entry to `status: Mitigated` (`residual_risk_score: 0.0`).

---

## 3. Real Public Test Data & Dual Live Dashboards

### Pinned Open-Source Targets (`/targets/`) & Historical Register (`/risk-register/historical/`)
- **`targets/owasp-juice-shop-v15.0.0/package.json`** — Real pinned manifest from `juice-shop/juice-shop@v15.0.0` (Node.js/npm).
- **`targets/apache-log4j-2.14.1/pom.xml`** — Real pinned Maven POM from `apache/logging-log4j2@rel/2.14.1` (triggers live Log4Shell / CISA KEV & ~100% EPSS hits).
- **`targets/owasp-webgoat-v2023.8/pom.xml`** — Real pinned Spring Boot Maven POM from `WebGoat/WebGoat@v2023.8`.
- **`targets/legacy-python-api/requirements.txt`** — Pinned historical PyPI stack (`Django`, `requests`, `urllib3`, `Pillow`, `cryptography`).
- **`targets/juice-shop-sbom.cdx.json`** — CycloneDX 1.5 SBOM demonstrating transitive dependency graph resolution & copyleft (`GPL-3.0-only`) license detection.
- **`risk-register/historical/HIST-*.yaml`** — 12 seeded real-world supply-chain incidents (**XZ Utils `CVE-2024-3094`**, **MOVEit `CVE-2023-34362`**, **Log4Shell `CVE-2021-44228`**, **OpenSSL Heartbleed**, **PAN-OS `CVE-2024-3400` Overdue SLA**, **curl `CVE-2023-38545` Expired Waiver**, **Confluence `CVE-2023-22515` Expiring Waiver**, and zero-CVE **OpenSSF maintainer hygiene**) so heatmaps and Executive Escalation views are immediately populated on day one.

### Dual Presentation: Streamlit Explorer + GitHub Pages Static Report
1. **Interactive Streamlit Explorer ([app.py](app.py) / [index.html](index.html)):** View the **Executive Escalation Queue** (overdue SLAs, expired waivers, CISA KEVs); filter risks by repository, status, and tier; inspect multi-ecosystem SBOM/manifest trees and OpenSSF Scorecard checks; drag the **Fast-Forward Clock (+Days)** slider to watch PR risk acceptances expire and auto-reopen in real time; test Policy Gate thresholds; and generate ready-to-commit Risk Acceptance PR YAML files.
2. **Auto-Generated GitHub Pages Static HTML Dashboard ([output/risk_register_dashboard.html](output/risk_register_dashboard.html)):** Rebuilt automatically by [`.github/workflows/supply-chain-risk-pipeline.yml`](.github/workflows/supply-chain-risk-pipeline.yml) on every push and daily schedule—requiring zero server runtime to browse live 5×5 Inherent vs. Residual Heatmaps, SLA Breach Countdowns, SBOM dependency trees, and the Risk Acceptance Audit Log.

---

## 4. Quickstart & Local Setup

### 1. Clone, Run the Supply Chain Scanner & Sync `/risk-register/*.yaml` (Zero Dependencies)
```bash
git clone https://github.com/jessn-dev/supply-chain-risk-register.git
cd supply-chain-risk-register

# Live enrichment against OSV.dev, FIRST.org EPSS, CISA KEV & OpenSSF Scorecard
python3 sync_risk_register.py --fallback-offline

# Enforce CI/CD deployment policy gate (exits with code 2 when BLOCKED)
python3 sync_risk_register.py --offline --enforce-policy-gate
```

### 2. Launch the Interactive Streamlit Dashboard
```bash
pip install -r requirements.txt
streamlit run app.py
```
*(Or preview the serverless Stlite WebAssembly version with zero installs: `python3 -m http.server 8000` → open `http://localhost:8000/`)*

### 3. Run Unit Tests
```bash
python3 -m unittest discover -s tests -v
```

---

## License & Disclaimer

Licensed under the [MIT License](LICENSE).

> **Disclaimer:** The scanned CycloneDX SBOM benchmarks (modeled on **OWASP Juice Shop** and an **Apache Log4j 2.14.1** Java microservice) are controlled, intentionally vulnerable reference datasets used solely for security engineering and GRC portfolio demonstration. Live vulnerability, EPSS, CISA KEV, and OpenSSF Scorecard data are pulled from public third-party APIs; outputs do not constitute formal legal, licensing, or compliance audit advice.
