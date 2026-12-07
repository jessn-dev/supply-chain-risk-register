"""Interactive Streamlit Explorer for the Supply Chain Risk Pipeline & Live Risk Register as Code.

Run locally:
    streamlit run app.py

Or host serverless on GitHub Pages via Stlite (`index.html`).
"""

from __future__ import annotations

import copy
import html
import json
import sys
import time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import altair as alt
import pandas as pd
import streamlit as st

from src.models import OpenSsfHealth, RiskRegisterEntry
from src.risk_engine import (
    YAML_HEADER,
    _compute_residual,
    _parse_iso_date,
    evaluate_application_gate,
    load_risk_policy,
    load_risk_register,
)
from src.sbom_parser import parse_target_manifest
from src.yaml_io import dump_yaml

BASE_DIR = Path(__file__).resolve().parent
POLICY_PATH = BASE_DIR / "config" / "risk_policy.json"
REGISTER_DIR = BASE_DIR / "risk-register"
SNAPSHOT_PATH = BASE_DIR / "data" / "offline_intel_snapshot.json"
TARGET_SBOMS = [
    BASE_DIR / "targets" / "owasp-juice-shop-v15.0.0" / "package.json",
    BASE_DIR / "targets" / "apache-log4j-2.14.1" / "pom.xml",
    BASE_DIR / "targets" / "owasp-webgoat-v2023.8" / "pom.xml",
    BASE_DIR / "targets" / "legacy-python-api" / "requirements.txt",
    BASE_DIR / "targets" / "juice-shop-sbom.cdx.json",
]
IS_BROWSER_WASM = sys.platform == "emscripten"


def _show_loading_overlay(placeholder: Any, title: str, subtitle: str) -> None:
    placeholder.markdown(
        f"""
        <style>
        @keyframes crm-spin {{ 0% {{ transform: rotate(0deg); }} 100% {{ transform: rotate(360deg); }} }}
        .crm-backdrop {{
          position: fixed; inset: 0; z-index: 999999;
          background: rgba(15, 23, 42, 0.72); backdrop-filter: blur(4px);
          display: flex; align-items: center; justify-content: center;
        }}
        .crm-card {{
          background: #1e293b; border: 1px solid #38bdf8; border-radius: 14px;
          padding: 1.75rem 2.25rem; text-align: center; max-width: 440px;
          box-shadow: 0 20px 50px rgba(0, 0, 0, 0.55);
        }}
        .crm-spinner {{
          width: 44px; height: 44px; border-radius: 50%;
          border: 4px solid rgba(56, 189, 248, 0.25); border-top-color: #38bdf8;
          animation: crm-spin 0.8s linear infinite; margin: 0 auto 1rem auto;
        }}
        .crm-title {{ color: #f8fafc; font-size: 1.05rem; font-weight: 700; margin-bottom: 0.35rem; }}
        .crm-sub {{ color: #94a3b8; font-size: 0.88rem; }}
        </style>
        <div class="crm-backdrop">
          <div class="crm-card">
            <div class="crm-spinner"></div>
            <div class="crm-title">{html.escape(title)}</div>
            <div class="crm-sub">{html.escape(subtitle)}</div>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    time.sleep(0.05)


def _simulate_date_transitions(
    entries: list[RiskRegisterEntry], sim_date: date
) -> tuple[list[RiskRegisterEntry], list[str]]:
    """Simulate SLA countdowns and automatic reopening of expired PR risk acceptances at `sim_date`."""
    simulated = copy.deepcopy(entries)
    reopened_ids: list[str] = []
    for e in simulated:
        if e.status == "Accepted":
            exp = _parse_iso_date(e.expiration_date)
            if exp is not None and exp < sim_date:
                e.status = "Open"
                e.audit_log.append(
                    {
                        "date": sim_date.strftime("%Y-%m-%d"),
                        "actor": "policy-simulator",
                        "action": "AUTO_REOPENED (SIMULATED)",
                        "note": f"PR risk acceptance expired on {e.expiration_date}.",
                    }
                )
                _compute_residual(e)
                reopened_ids.append(e.risk_id)
    return simulated, reopened_ids


def _build_5x5_heatmap(entries: list[RiskRegisterEntry], *, mode: str, title: str) -> alt.Chart:
    """Build a 5x5 Likelihood x Impact heatmap using clean snake_case Vega-Lite field names."""
    buckets: dict[tuple[int, int], list[RiskRegisterEntry]] = {}
    for e in entries:
        if mode == "residual" and e.status == "Mitigated":
            continue
        lk = e.inherent_likelihood if mode == "inherent" else e.residual_likelihood
        imp = e.inherent_impact if mode == "inherent" else e.residual_impact
        buckets.setdefault((min(5, max(1, lk)), min(5, max(1, imp))), []).append(e)

    rows = []
    for lk in range(1, 6):
        for imp in range(1, 6):
            items = buckets.get((lk, imp), [])
            prod = lk * imp
            zone = "Critical" if prod >= 15 else ("High" if prod >= 10 else ("Medium" if prod >= 5 else "Low"))
            rows.append(
                {
                    "likelihood": lk,
                    "impact": imp,
                    "count": len(items),
                    "zone": zone,
                    "risk_ids": ", ".join(e.risk_id for e in items) if items else "None",
                    "label": str(len(items)),
                }
            )
    df_hm = pd.DataFrame(rows)

    base = (
        alt.Chart(df_hm)
        .encode(
            x=alt.X("impact:O", title="Impact (1=Negligible → 5=Severe)", axis=alt.Axis(labelAngle=0)),
            y=alt.Y("likelihood:O", sort=[5, 4, 3, 2, 1], title="Likelihood (1=Rare → 5=Almost Certain)"),
        )
        .properties(height=alt.Step(54))
    )
    rects = base.mark_rect(stroke="#0f172a", strokeWidth=2, cornerRadius=6).encode(
        color=alt.Color(
            "zone:N",
            scale=alt.Scale(
                domain=["Low", "Medium", "High", "Critical"],
                range=["#14532d", "#713f12", "#9a3412", "#7f1d1d"],
            ),
            legend=alt.Legend(orient="bottom", title="Risk Zone"),
        ),
        tooltip=[
            alt.Tooltip("zone:N", title="Zone"),
            alt.Tooltip("likelihood:O", title="Likelihood"),
            alt.Tooltip("impact:O", title="Impact"),
            alt.Tooltip("count:Q", title="Risk Count"),
            alt.Tooltip("risk_ids:N", title="Risk IDs"),
        ],
    )
    text = base.mark_text(fontSize=16, fontWeight="bold", color="#f8fafc").encode(text="label:N")
    return (rects + text).properties(title=title, height=alt.Step(54))


def main() -> None:
    st.set_page_config(
        page_title="Supply Chain Risk Pipeline & Live Risk Register as Code",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )

    st.title("🛡️ Supply Chain Risk Pipeline & Live Risk Register as Code")
    st.caption(
        "GitOps Continuous Risk Management: CycloneDX SBOM (Syft) + OSV.dev + FIRST.org EPSS + "
        "CISA KEV + OpenSSF Scorecard synced directly with Git-tracked `/risk-register/*.yaml`."
    )

    base_policy = load_risk_policy(POLICY_PATH)
    raw_entries = load_risk_register(REGISTER_DIR)
    intel_snapshot = json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8")) if SNAPSHOT_PATH.exists() else {}

    # Load SBOM & real pinned manifest component trees
    repo_sboms: dict[str, tuple[str, list[Any]]] = {}
    for spath in TARGET_SBOMS:
        if spath.exists():
            rname, comps = parse_target_manifest(spath)
            repo_sboms[rname] = (str(spath), comps)

    openssf_raw = intel_snapshot.get("openssf", {})
    openssf_by_repo = {
        k: OpenSsfHealth(
            github_repo=k,
            score=v.get("score"),
            date=str(v.get("date", "")),
            checks=dict(v.get("checks", {})),
        )
        for k, v in openssf_raw.items()
    }

    all_repos = sorted({e.repository for e in raw_entries} | set(repo_sboms.keys()))

    # ------------------------------------------------------------------
    # Sidebar: Filters, SLA Expiration Simulator & Policy Gate Tuning
    # ------------------------------------------------------------------
    with st.sidebar:
        st.header("⚙️ Governance & Simulation Controls")

        selected_repos = st.multiselect("Repositories", options=all_repos, default=all_repos)
        selected_statuses = st.multiselect(
            "Risk Status",
            options=["Open", "Accepted", "Mitigated"],
            default=["Open", "Accepted", "Mitigated"],
        )
        selected_tiers = st.multiselect(
            "Risk Tier",
            options=["Critical", "High", "Medium", "Low"],
            default=["Critical", "High", "Medium", "Low"],
        )

        st.divider()
        st.subheader("⏱️ SLA & Acceptance Expiration Simulator")
        days_forward = st.slider(
            "Fast-Forward Clock (+Days)",
            0,
            120,
            0,
            5,
            help="Simulate future dates to test automatic reopening of expired PR risk acceptances and SLA breaches.",
        )
        today_base = datetime.now(timezone.utc).date()
        sim_date = today_base + timedelta(days=days_forward)
        st.caption(f"Simulated evaluation date: **`{sim_date.strftime('%Y-%m-%d')}`**")

        st.divider()
        st.subheader("🚦 Deployment Policy Gate Simulator")
        max_app_score = st.slider(
            "Max Allowed Application Risk Score",
            30.0,
            95.0,
            float(base_policy["deployment_gate"]["max_application_risk_score"]),
            5.0,
        )
        block_kev = st.checkbox(
            "Block on Unaccepted CISA KEV",
            value=bool(base_policy["deployment_gate"]["block_on_unaccepted_cisa_kev"]),
        )
        block_lic = st.checkbox(
            "Block on Restricted OSS License (GPL/AGPL)",
            value=bool(base_policy["deployment_gate"]["block_on_restricted_license"]),
        )
        if IS_BROWSER_WASM:
            st.divider()
            st.markdown("[📄 Open Auto-Generated Static HTML Report](./report.html)")

    # ------------------------------------------------------------------
    # Re-evaluate Risk Register & Policy Gates (with Loading Overlay)
    # ------------------------------------------------------------------
    overlay = st.empty()
    _show_loading_overlay(
        overlay,
        "Evaluating GitOps Risk Register & Policy Gate…",
        f"Evaluating {len(raw_entries)} YAML risk records as of {sim_date.strftime('%Y-%m-%d')} (Max Gate Score: {max_app_score:.0f}).",
    )
    t0 = time.perf_counter()
    try:
        tuned_policy = copy.deepcopy(base_policy)
        tuned_policy["deployment_gate"]["max_application_risk_score"] = max_app_score
        tuned_policy["deployment_gate"]["block_on_unaccepted_cisa_kev"] = block_kev
        tuned_policy["deployment_gate"]["block_on_restricted_license"] = block_lic

        sim_entries, auto_reopened = _simulate_date_transitions(raw_entries, sim_date)
        app_reports = []
        for rname, (spath, comps) in repo_sboms.items():
            if rname not in selected_repos:
                continue
            r_entries = [e for e in sim_entries if e.repository == rname]
            r_openssf = {
                c.github_repo: openssf_by_repo[c.github_repo]
                for c in comps
                if c.github_repo and c.github_repo in openssf_by_repo
            }
            app_reports.append(
                evaluate_application_gate(rname, spath, comps, r_entries, r_openssf, tuned_policy)
            )
    finally:
        overlay.empty()
    elapsed = time.perf_counter() - t0

    param_sig = (tuple(selected_repos), tuple(selected_statuses), tuple(selected_tiers), days_forward, max_app_score, block_kev, block_lic)
    if st.session_state.get("last_crm_sig") and st.session_state["last_crm_sig"] != param_sig:
        st.toast(f"Risk register re-evaluated in {elapsed:.2f}s (as of {sim_date})", icon="✅")
    st.session_state["last_crm_sig"] = param_sig

    st.caption(
        f"✅ **Parameters processed** in `{elapsed:.2f}s` · Evaluation Date `{sim_date}` · "
        f"Policy Gate Max Score `{max_app_score:.0f}`"
    )

    if auto_reopened:
        st.warning(
            f"⏰ **Expired Risk Acceptance Alert (+{days_forward}d):** "
            f"{len(auto_reopened)} PR-approved risk acceptance(s) expired and **auto-reopened**: "
            f"`{', '.join(auto_reopened)}`"
        )

    filtered = [
        e
        for e in sim_entries
        if e.repository in selected_repos
        and e.status in selected_statuses
        and e.risk_tier in selected_tiers
    ]

    # ------------------------------------------------------------------
    # Executive KPI Row
    # ------------------------------------------------------------------
    open_list = [e for e in filtered if e.status == "Open"]
    accepted_list = [e for e in filtered if e.status == "Accepted"]
    mitigated_list = [e for e in filtered if e.status == "Mitigated"]
    kev_open = sum(1 for e in open_list if e.cisa_kev)
    overdue_open = sum(
        1
        for e in open_list
        if (_parse_iso_date(e.sla_due_date) is not None and (_parse_iso_date(e.sla_due_date) - sim_date).days < 0)
    )
    blocked_count = sum(1 for r in app_reports if r.deployment_gate == "BLOCK")

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Tracked YAML Risks", len(filtered), f"{len(open_list)} Open · {len(accepted_list)} Accepted · {len(mitigated_list)} Mitigated")
    k2.metric("Unaccepted CISA KEVs", kev_open, "Immediate 7-day SLA", delta_color="inverse")
    k3.metric("Overdue Remediation SLAs", overdue_open, f"As of {sim_date}", delta_color="inverse")
    k4.metric("Deployment Policy Gates", f"{blocked_count}/{len(app_reports)} BLOCKED", f"Max Score ≤ {max_app_score:.0f}", delta_color="inverse")

    # Executive Escalation Queue (Overdue SLAs, Expired Waivers, Open CISA KEVs)
    escalations = [
        e
        for e in open_list
        if e.cisa_kev
        or (
            _parse_iso_date(e.sla_due_date) is not None
            and (_parse_iso_date(e.sla_due_date) - sim_date).days < 0
        )
        or e.risk_id in auto_reopened
    ]
    if escalations:
        with st.expander(f"🚨 Executive Escalation Queue ({len(escalations)} Urgent Action Items — Overdue SLAs, Expired Waivers & CISA KEVs)", expanded=True):
            esc_rows = []
            for e in sorted(escalations, key=lambda x: (-x.residual_risk_score, x.sla_due_date)):
                due_dt = _parse_iso_date(e.sla_due_date)
                days_delta = (due_dt - sim_date).days if due_dt else None
                triggers = []
                if e.cisa_kev:
                    triggers.append("CISA KEV")
                if e.risk_id in auto_reopened:
                    triggers.append("EXPIRED WAIVER")
                if days_delta is not None and days_delta < 0:
                    triggers.append(f"OVERDUE {abs(days_delta)}d")
                esc_rows.append(
                    {
                        "Risk ID": e.risk_id,
                        "Trigger": " · ".join(triggers),
                        "Repository": e.repository,
                        "CVE": e.cve_id,
                        "Component": e.affected_component,
                        "EPSS (%)": round(e.epss_probability * 100.0, 1),
                        "Residual Score": e.residual_risk_score,
                        "Owner": e.risk_owner,
                        "SLA Due": e.sla_due_date,
                    }
                )
            st.dataframe(pd.DataFrame(esc_rows), use_container_width=True, hide_index=True)

    # ------------------------------------------------------------------
    # Tabs
    # ------------------------------------------------------------------
    tab_hm, tab_reg, tab_sbom, tab_pr = st.tabs(
        [
            "🔥 Inherent vs. Residual Heatmaps & Gates",
            f"📋 Risk Register & SLA Countdown ({len(filtered)})",
            "🌳 SBOM Dependency Tree & OpenSSF Health",
            "🔐 PR Risk Acceptance Audit & YAML Generator",
        ]
    )

    with tab_hm:
        st.subheader("CI/CD Application Deployment Policy Gates")
        gcols = st.columns(max(1, len(app_reports)))
        for col, rep in zip(gcols, app_reports):
            if rep.deployment_gate == "BLOCK":
                col.error(
                    f"**🚫 BLOCK — `{rep.repository}`** (Score **{rep.application_risk_score:.1f}** / {rep.policy_max_score:.0f})\n\n"
                    + "\n".join(f"- {reason}" for reason in rep.gate_reasons)
                )
            else:
                col.success(
                    f"**✅ PASS — `{rep.repository}`** (Score **{rep.application_risk_score:.1f}** / {rep.policy_max_score:.0f})\n\n"
                    "All supply-chain policy gates satisfied."
                )

        h1, h2 = st.columns(2)
        with h1:
            st.altair_chart(
                _build_5x5_heatmap(filtered, mode="inherent", title="Inherent Risk Heatmap (Before Controls)"),
                use_container_width=True,
            )
        with h2:
            st.altair_chart(
                _build_5x5_heatmap(filtered, mode="residual", title="Residual Risk Heatmap (After PR Acceptances / Controls)"),
                use_container_width=True,
            )

    with tab_reg:
        if not filtered:
            st.info("No risks match the selected sidebar filters.")
        else:
            rows = []
            for e in sorted(filtered, key=lambda x: (-x.residual_risk_score, x.risk_id)):
                due_dt = _parse_iso_date(e.sla_due_date)
                exp_dt = _parse_iso_date(e.expiration_date)
                if e.status == "Mitigated":
                    sla_status = "Mitigated"
                elif e.status == "Accepted" and exp_dt:
                    sla_status = f"Accepted ({(exp_dt - sim_date).days}d until expiry)"
                elif due_dt:
                    delta = (due_dt - sim_date).days
                    sla_status = f"OVERDUE ({abs(delta)}d)" if delta < 0 else f"{delta}d remaining"
                else:
                    sla_status = "—"

                rows.append(
                    {
                        "Risk ID": e.risk_id,
                        "Repository": e.repository,
                        "CVE / Policy ID": e.cve_id,
                        "Component": e.affected_component,
                        "CVSS": e.cvss_score,
                        "EPSS (%)": round(e.epss_probability * 100.0, 1),
                        "CISA KEV": "YES" if e.cisa_kev else "No",
                        "OpenSSF": e.openssf_score if e.openssf_score is not None else "N/A",
                        "Inherent": e.inherent_risk_score,
                        "Residual": e.residual_risk_score,
                        "Tier": e.risk_tier,
                        "Status": e.status,
                        "SLA / Expiry": sla_status,
                        "Fixed Version": e.fixed_version or "Review",
                    }
                )
            st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

    with tab_sbom:
        st.subheader("CycloneDX SBOM Dependency Tree & OpenSSF Scorecard Maintainer Health")
        comp_rows = []
        for rname, (_, comps) in repo_sboms.items():
            if rname not in selected_repos:
                continue
            for c in comps:
                os_h = openssf_by_repo.get(c.github_repo) if c.github_repo else None
                checks_str = (
                    ", ".join(f"{k}:{v}" for k, v in os_h.checks.items())
                    if os_h and os_h.checks
                    else "—"
                )
                comp_rows.append(
                    {
                        "Repository": rname,
                        "Component": c.display_name,
                        "Ecosystem": c.ecosystem,
                        "Depth": "Transitive" if c.is_transitive else "Direct",
                        "Introduced By": ", ".join(c.introduced_by) if c.introduced_by else "Root Manifest",
                        "License": c.license_id,
                        "Upstream GitHub": c.github_repo or "—",
                        "OpenSSF Score": f"{os_h.score:.1f}/10" if (os_h and os_h.score is not None) else "N/A",
                        "Key Scorecard Checks": checks_str,
                    }
                )
        if comp_rows:
            st.dataframe(pd.DataFrame(comp_rows), use_container_width=True, hide_index=True)

    with tab_pr:
        c_log, c_gen = st.columns([1.2, 1.0])
        with c_log:
            st.subheader("GitOps Risk Acceptance & Lifecycle Audit Log")
            audit_rows = []
            for e in sim_entries:
                if e.repository not in selected_repos:
                    continue
                for ev in reversed(e.audit_log):
                    audit_rows.append(
                        {
                            "Date": ev.get("date", ""),
                            "Risk ID": e.risk_id,
                            "CVE": e.cve_id,
                            "Action": ev.get("action", ""),
                            "Actor": ev.get("actor", ""),
                            "PR": e.pr_reference or "—",
                            "Note": ev.get("note", ""),
                        }
                    )
            st.dataframe(pd.DataFrame(audit_rows), use_container_width=True, hide_index=True)

        with c_gen:
            st.subheader("Generate Risk Acceptance PR YAML")
            open_choices = {f"{e.risk_id} — {e.cve_id} ({e.affected_component})": e for e in open_list}
            if not open_choices:
                st.success("No Open risks currently require a Risk Acceptance PR.")
            else:
                pick = st.selectbox("Select Open Risk", list(open_choices.keys()))
                chosen = copy.deepcopy(open_choices[pick])
                approver = st.text_input("Approver (GitHub handle / title)", value="@ciso-approver")
                pr_ref = st.text_input("Pull Request Reference", value="PR #52")
                exp_days = st.slider("Acceptance Window (Days)", 15, 90, 45, 5)
                justification = st.text_area(
                    "Business Justification",
                    value="Upgrade scheduled for next maintenance window; compensating WAF virtual patching verified.",
                )
                controls_txt = st.text_input(
                    "Compensating Controls (semicolon-separated)",
                    value="WAF virtual patch rule enabled; Egress firewall restricted",
                )

                exp_str = (sim_date + timedelta(days=exp_days)).strftime("%Y-%m-%d")
                chosen.status = "Accepted"
                chosen.approved_by = approver
                chosen.pr_reference = pr_ref
                chosen.business_justification = justification
                chosen.expiration_date = exp_str
                chosen.compensating_controls = [c.strip() for c in controls_txt.split(";") if c.strip()]
                chosen.audit_log.append(
                    {
                        "date": sim_date.strftime("%Y-%m-%d"),
                        "actor": approver,
                        "action": "PR_ACCEPTED",
                        "note": f"Temporary {exp_days}-day acceptance via {pr_ref} (expires {exp_str}).",
                    }
                )
                _compute_residual(chosen)
                yaml_text = dump_yaml(chosen.to_dict(), header_comment=YAML_HEADER)

                st.download_button(
                    f"📥 Download {chosen.risk_id}.yaml for Git PR",
                    data=yaml_text,
                    file_name=f"{chosen.risk_id}.yaml",
                    mime="text/yaml",
                    type="primary",
                    use_container_width=True,
                )
                with st.expander("Preview Generated YAML Diff"):
                    st.code(yaml_text, language="yaml")


if __name__ == "__main__":
    main()
