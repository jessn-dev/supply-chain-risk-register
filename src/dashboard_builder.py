"""Interactive Static HTML Risk Register Dashboard, Markdown Summary & JSON Snapshot builder."""

from __future__ import annotations

import html
import json
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from .models import AppRiskReport, RiskRegisterEntry


def _days_until(iso_date: str | None, today: date) -> int | None:
    if not iso_date:
        return None
    try:
        dt = datetime.strptime(iso_date[:10], "%Y-%m-%d").date()
        return (dt - today).days
    except ValueError:
        return None


def _heatmap_cell_color(likelihood: int, impact: int) -> str:
    product = likelihood * impact
    if product >= 15:
        return "#7f1d1d"  # Critical red
    if product >= 10:
        return "#9a3412"  # High orange
    if product >= 5:
        return "#713f12"  # Medium amber
    return "#14532d"  # Low green


def _render_heatmap_html(entries: list[RiskRegisterEntry], *, mode: str) -> str:
    """Render a 5x5 Likelihood x Impact heatmap (mode='inherent' or 'residual')."""
    grid: dict[tuple[int, int], list[RiskRegisterEntry]] = {}
    for e in entries:
        if mode == "residual" and e.status == "Mitigated":
            continue
        lk = e.inherent_likelihood if mode == "inherent" else e.residual_likelihood
        imp = e.inherent_impact if mode == "inherent" else e.residual_impact
        lk = min(5, max(1, lk))
        imp = min(5, max(1, imp))
        grid.setdefault((lk, imp), []).append(e)

    rows_html = []
    # Rows: Likelihood 5 (top) down to 1 (bottom)
    lk_labels = {5: "5 · Almost Certain", 4: "4 · Likely", 3: "3 · Possible", 2: "2 · Unlikely", 1: "1 · Rare"}
    for lk in range(5, 0, -1):
        cells = [f"<th class='hm-ylabel'>{lk_labels[lk]}</th>"]
        for imp in range(1, 6):
            bucket = grid.get((lk, imp), [])
            bg = _heatmap_cell_color(lk, imp)
            tooltip = ", ".join(f"{e.risk_id} ({e.cve_id})" for e in bucket) if bucket else "No risks"
            count_badge = f"<span class='hm-count'>{len(bucket)}</span>" if bucket else "<span class='hm-zero'>0</span>"
            pills = "".join(
                f"<span class='hm-pill'>{html.escape(e.risk_id.split('-')[-1])}</span>"
                for e in bucket[:3]
            )
            extra = f"<span class='hm-pill'>+{len(bucket) - 3}</span>" if len(bucket) > 3 else ""
            cells.append(
                f"<td class='hm-cell' style='background:{bg}' title='{html.escape(tooltip)}'>"
                f"{count_badge}<div class='hm-pills'>{pills}{extra}</div></td>"
            )
        rows_html.append(f"<tr>{''.join(cells)}</tr>")

    return (
        "<table class='heatmap'>"
        "<thead><tr><th>Likelihood \\ Impact</th>"
        "<th>1 · Negligible</th><th>2 · Minor</th><th>3 · Moderate</th><th>4 · Major</th><th>5 · Severe</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows_html)}</tbody></table>"
    )


def render_static_dashboard_html(
    entries: list[RiskRegisterEntry],
    app_reports: list[AppRiskReport],
    *,
    today: date | None = None,
) -> str:
    """Build a self-contained, interactive static HTML Risk Register & SBOM Governance Dashboard."""
    today_dt = today or datetime.now(timezone.utc).date()
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    open_entries = [e for e in entries if e.status == "Open"]
    accepted_entries = [e for e in entries if e.status == "Accepted"]
    mitigated_entries = [e for e in entries if e.status == "Mitigated"]
    kev_open = sum(1 for e in open_entries if e.cisa_kev)
    overdue_count = sum(
        1
        for e in open_entries
        if (_days_until(e.sla_due_date, today_dt) or 0) < 0
    )
    blocked_apps = sum(1 for r in app_reports if r.deployment_gate == "BLOCK")

    # App Policy Gate Cards
    app_cards = []
    for r in app_reports:
        gate_cls = "gate-block" if r.deployment_gate == "BLOCK" else "gate-pass"
        reasons_html = "".join(f"<li>{html.escape(reason)}</li>" for reason in r.gate_reasons) or "<li>All policy thresholds satisfied.</li>"
        app_cards.append(
            "<div class='app-card'>"
            f"<div class='app-card-head'><div><strong>{html.escape(r.repository)}</strong><br>"
            f"<small>{r.total_components} components ({r.direct_components} direct · {r.transitive_components} transitive)</small></div>"
            f"<span class='gate-badge {gate_cls}'>{html.escape(r.deployment_gate)} · Score {r.application_risk_score:.1f}/{r.policy_max_score:.0f}</span></div>"
            f"<ul class='gate-reasons'>{reasons_html}</ul>"
            "</div>"
        )

    # Risk Register Table Rows
    repos = sorted({e.repository for e in entries})
    repo_opts = "".join(f"<option value='{html.escape(r)}'>{html.escape(r)}</option>" for r in repos)

    table_rows = []
    for e in sorted(entries, key=lambda x: (-x.residual_risk_score, x.risk_id)):
        tier_cls = e.risk_tier.lower()
        status_cls = e.status.lower()
        days_left = _days_until(e.sla_due_date, today_dt)
        if e.status == "Mitigated":
            sla_badge = "<span class='sla-ok'>Mitigated</span>"
        elif e.status == "Accepted":
            exp_days = _days_until(e.expiration_date, today_dt)
            if exp_days is not None and exp_days < 0:
                sla_badge = f"<span class='sla-overdue'>EXPIRED ({abs(exp_days)}d ago)</span>"
            elif exp_days is not None:
                sla_badge = f"<span class='sla-accepted'>Expires in {exp_days}d ({html.escape(e.expiration_date or '')})</span>"
            else:
                sla_badge = "<span class='sla-accepted'>Accepted</span>"
        elif days_left is not None and days_left < 0:
            sla_badge = f"<span class='sla-overdue'>OVERDUE {abs(days_left)}d ({html.escape(e.sla_due_date)})</span>"
        elif days_left is not None and days_left <= 7:
            sla_badge = f"<span class='sla-warn'>{days_left}d left ({html.escape(e.sla_due_date)})</span>"
        else:
            sla_badge = f"<span class='sla-ok'>{days_left}d left ({html.escape(e.sla_due_date)})</span>"

        kev_tag = " <span class='kev-tag'>CISA KEV</span>" if e.cisa_kev else ""
        os_str = f"{e.openssf_score:.1f}/10" if e.openssf_score is not None else "N/A"
        epss_str = f"{e.epss_probability * 100:.1f}%" if e.cvss_score > 0 or e.epss_probability > 0 else "—"
        cvss_str = f"{e.cvss_score:.1f}" if e.cvss_score > 0 else "—"

        table_rows.append(
            f"<tr data-repo='{html.escape(e.repository)}' data-status='{html.escape(e.status)}' data-tier='{html.escape(e.risk_tier)}'>"
            f"<td><code>{html.escape(e.risk_id)}</code></td>"
            f"<td><strong>{html.escape(e.cve_id)}</strong>{kev_tag}<br><small>{html.escape(e.title)}</small></td>"
            f"<td><code>{html.escape(e.repository)}</code><br><small>{html.escape(e.affected_component)}</small></td>"
            f"<td class='num'>{cvss_str} / {epss_str}</td>"
            f"<td class='num'>{os_str}</td>"
            f"<td class='num'><strong>{e.inherent_risk_score:.1f}</strong> → <strong>{e.residual_risk_score:.1f}</strong></td>"
            f"<td><span class='badge badge-{tier_cls}'>{html.escape(e.risk_tier)}</span></td>"
            f"<td><span class='status status-{status_cls}'>{html.escape(e.status)}</span></td>"
            f"<td>{sla_badge}</td>"
            f"<td><small>{html.escape(e.fixed_version or 'Review')}</small></td>"
            "</tr>"
        )

    # SBOM Dependency Tree & OpenSSF Health
    sbom_rows = []
    for r in app_reports:
        for c in r.components:
            gh = c.get("github_repo")
            os_info = r.openssf_health.get(gh, {}) if gh else {}
            os_score = os_info.get("score")
            os_badge = (
                f"<span class='badge badge-{'low' if os_score >= 6.5 else ('medium' if os_score >= 4.5 else 'critical')}'>{os_score:.1f}/10</span>"
                if os_score is not None
                else "<span class='muted'>N/A</span>"
            )
            dep_type = "Transitive" if c.get("is_transitive") else "Direct"
            via = ", ".join(c.get("introduced_by") or []) or "Root manifest"
            sbom_rows.append(
                "<tr>"
                f"<td><code>{html.escape(r.repository)}</code></td>"
                f"<td><strong>{html.escape(c['name'])}</strong>@{html.escape(c['version'])}</td>"
                f"<td>{html.escape(c['ecosystem'])}</td>"
                f"<td>{dep_type}<br><small>via {html.escape(via)}</small></td>"
                f"<td><code>{html.escape(c['license_id'])}</code></td>"
                f"<td>{os_badge}</td>"
                "</tr>"
            )

    # Audit Log & Risk Acceptances
    audit_rows = []
    for e in entries:
        if e.status == "Accepted" or e.business_justification or len(e.audit_log) > 0:
            for ev in reversed(e.audit_log[-3:]):
                pr_meta = f" · {e.pr_reference}" if e.pr_reference else ""
                just = f"<br><small>Justification: {html.escape(e.business_justification)}</small>" if e.business_justification else ""
                audit_rows.append(
                    "<tr>"
                    f"<td><code>{html.escape(ev.get('date', ''))}</code></td>"
                    f"<td><code>{html.escape(e.risk_id)}</code> ({html.escape(e.cve_id)})</td>"
                    f"<td><strong>{html.escape(ev.get('action', ''))}</strong></td>"
                    f"<td>{html.escape(ev.get('actor', ''))}{html.escape(pr_meta)}</td>"
                    f"<td>{html.escape(ev.get('note', ''))}{just}</td>"
                    "</tr>"
                )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Live Supply Chain Risk Register Dashboard</title>
<style>
  :root {{ --bg:#0f172a; --card:#1e293b; --muted:#94a3b8; --text:#f1f5f9; --border:#334155; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 2rem; line-height: 1.5; }}
  .container {{ max-width: 1360px; margin: 0 auto; }}
  .subtitle {{ color: var(--muted); margin-bottom: 1.5rem; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr)); gap: 1rem; margin-bottom: 1.5rem; }}
  .kpi {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 1rem 1.25rem; }}
  .kpi .label {{ color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; }}
  .kpi .val {{ font-size: 1.75rem; font-weight: 700; margin-top: 0.2rem; color: #38bdf8; }}
  .apps-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(380px, 1fr)); gap: 1rem; margin-bottom: 2rem; }}
  .app-card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 1rem 1.25rem; }}
  .app-card-head {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 0.75rem; }}
  .gate-badge {{ padding: 0.3rem 0.65rem; border-radius: 999px; font-size: 0.78rem; font-weight: 700; white-space: nowrap; }}
  .gate-block {{ background: #7f1d1d; color: #fca5a5; }}
  .gate-pass {{ background: #14532d; color: #86efac; }}
  .gate-reasons {{ margin: 0.65rem 0 0 1.15rem; padding: 0; font-size: 0.88rem; color: #cbd5e1; }}
  .hm-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(460px, 1fr)); gap: 1.25rem; margin-bottom: 2rem; }}
  .hm-card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 1rem 1.25rem; }}
  table.heatmap {{ width: 100%; border-collapse: separate; border-spacing: 4px; }}
  table.heatmap th {{ font-size: 0.74rem; color: var(--muted); padding: 0.35rem; text-align: center; }}
  table.heatmap th.hm-ylabel {{ text-align: right; white-space: nowrap; }}
  td.hm-cell {{ text-align: center; border-radius: 6px; padding: 0.45rem 0.25rem; min-width: 68px; vertical-align: middle; }}
  .hm-count {{ font-size: 1.15rem; font-weight: 700; display: block; }}
  .hm-zero {{ font-size: 0.85rem; opacity: 0.45; display: block; }}
  .hm-pills {{ margin-top: 2px; }}
  .hm-pill {{ display: inline-block; background: rgba(15,23,42,0.55); border-radius: 4px; padding: 0 4px; font-size: 0.68rem; margin: 1px; }}
  .filters {{ display: flex; flex-wrap: wrap; gap: 0.75rem; margin-bottom: 1rem; }}
  .filters input, .filters select {{ background: var(--card); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 0.5rem 0.75rem; font-size: 0.9rem; }}
  table.data {{ width: 100%; border-collapse: collapse; background: var(--card); border-radius: 10px; overflow: hidden; margin-bottom: 2rem; }}
  table.data th, table.data td {{ padding: 0.68rem 0.75rem; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
  table.data th {{ background: #0b1220; color: var(--muted); font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.04em; }}
  td.num, th.num {{ text-align: right; }}
  .badge, .status {{ display: inline-block; padding: 0.18rem 0.55rem; border-radius: 999px; font-size: 0.74rem; font-weight: 700; }}
  .badge-critical {{ background: #7f1d1d; color: #fca5a5; }}
  .badge-high {{ background: #9a3412; color: #fdba74; }}
  .badge-medium {{ background: #713f12; color: #fde047; }}
  .badge-low {{ background: #14532d; color: #86efac; }}
  .status-open {{ background: #7f1d1d; color: #fecaca; }}
  .status-accepted {{ background: #1e3a8a; color: #bfdbfe; }}
  .status-mitigated {{ background: #14532d; color: #86efac; }}
  .kev-tag {{ display: inline-block; background: #dc2626; color: #fff; font-size: 0.68rem; font-weight: 700; padding: 0.1rem 0.4rem; border-radius: 4px; margin-left: 4px; }}
  .sla-overdue {{ color: #fca5a5; font-weight: 700; font-size: 0.82rem; }}
  .sla-warn {{ color: #fde047; font-weight: 600; font-size: 0.82rem; }}
  .sla-accepted {{ color: #93c5fd; font-size: 0.82rem; }}
  .sla-ok {{ color: #86efac; font-size: 0.82rem; }}
  .muted {{ color: var(--muted); }}
  code {{ background: #0b1220; padding: 0.1rem 0.35rem; border-radius: 4px; font-size: 0.84em; }}
</style>
</head>
<body>
<div class="container">
  <h1>🛡️ Continuous Supply Chain Risk Register (Risk-as-Code)</h1>
  <p class="subtitle">Generated UTC: <code>{html.escape(generated_at)}</code> · Sources: CycloneDX SBOM (Syft) + OSV.dev + FIRST.org EPSS + CISA KEV + OpenSSF Scorecard + Git-tracked <code>/risk-register/*.yaml</code></p>

  <div class="kpis">
    <div class="kpi"><div class="label">Total Registered Risks</div><div class="val">{len(entries)}</div></div>
    <div class="kpi"><div class="label">Open / Accepted / Mitigated</div><div class="val">{len(open_entries)} / {len(accepted_entries)} / {len(mitigated_entries)}</div></div>
    <div class="kpi"><div class="label">Unaccepted CISA KEVs</div><div class="val" style="color:#f87171">{kev_open}</div></div>
    <div class="kpi"><div class="label">Overdue SLAs</div><div class="val" style="color:#fbbf24">{overdue_count}</div></div>
    <div class="kpi"><div class="label">Blocked Deployments</div><div class="val" style="color:{'#f87171' if blocked_apps else '#34d399'}">{blocked_apps} / {len(app_reports)}</div></div>
  </div>

  <h2>Deployment Policy Gate Status</h2>
  <div class="apps-grid">{"".join(app_cards)}</div>

  <h2>Inherent vs. Residual Risk Heatmaps (5×5 Matrix)</h2>
  <div class="hm-grid">
    <div class="hm-card">
      <h3>Inherent Risk Heatmap (Before Controls &amp; Acceptances)</h3>
      {_render_heatmap_html(entries, mode="inherent")}
    </div>
    <div class="hm-card">
      <h3>Residual Risk Heatmap (Active Risks After Controls / PR Acceptances)</h3>
      {_render_heatmap_html(entries, mode="residual")}
    </div>
  </div>

  <h2>Live Risk Register &amp; SLA Breach Countdown</h2>
  <div class="filters">
    <input id="qSearch" type="search" placeholder="Search CVE, component, or RISK ID..." oninput="filterTable()" />
    <select id="qRepo" onchange="filterTable()"><option value="">All Repositories</option>{repo_opts}</select>
    <select id="qStatus" onchange="filterTable()">
      <option value="">All Statuses</option><option value="Open">Open</option><option value="Accepted">Accepted</option><option value="Mitigated">Mitigated</option>
    </select>
    <select id="qTier" onchange="filterTable()">
      <option value="">All Tiers</option><option value="Critical">Critical</option><option value="High">High</option><option value="Medium">Medium</option><option value="Low">Low</option>
    </select>
  </div>
  <table class="data" id="riskTable">
    <thead>
      <tr>
        <th>Risk ID</th><th>Finding / CVE</th><th>Repo &amp; Component</th>
        <th class="num">CVSS / EPSS</th><th class="num">OpenSSF</th>
        <th class="num">Inh → Res</th><th>Tier</th><th>Status</th><th>SLA / Expiration</th><th>Fix Version</th>
      </tr>
    </thead>
    <tbody>{"".join(table_rows)}</tbody>
  </table>

  <h2>SBOM Dependency Tree &amp; OpenSSF Scorecard Health</h2>
  <table class="data">
    <thead>
      <tr><th>Repository</th><th>Component</th><th>Ecosystem</th><th>Dependency Path</th><th>License</th><th>OpenSSF Health</th></tr>
    </thead>
    <tbody>{"".join(sbom_rows)}</tbody>
  </table>

  <h2>GitOps Risk Acceptance &amp; Lifecycle Audit Log</h2>
  <table class="data">
    <thead>
      <tr><th>Date</th><th>Risk ID</th><th>Action</th><th>Actor / PR</th><th>Audit Note &amp; Justification</th></tr>
    </thead>
    <tbody>{"".join(audit_rows)}</tbody>
  </table>
</div>
<script>
function filterTable() {{
  const q = document.getElementById('qSearch').value.toLowerCase();
  const repo = document.getElementById('qRepo').value;
  const status = document.getElementById('qStatus').value;
  const tier = document.getElementById('qTier').value;
  document.querySelectorAll('#riskTable tbody tr').forEach(tr => {{
    const okQ = !q || tr.innerText.toLowerCase().includes(q);
    const okR = !repo || tr.dataset.repo === repo;
    const okS = !status || tr.dataset.status === status;
    const okT = !tier || tr.dataset.tier === tier;
    tr.style.display = (okQ && okR && okS && okT) ? '' : 'none';
  }});
}}
</script>
</body>
</html>
"""


def write_dashboard_artifacts(
    entries: list[RiskRegisterEntry],
    app_reports: list[AppRiskReport],
    output_dir: str | Path,
    *,
    today: date | None = None,
) -> dict[str, Path]:
    """Write interactive HTML dashboard, Markdown brief, and JSON scan snapshot."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    html_path = out / "risk_register_dashboard.html"
    md_path = out / "risk_register_summary.md"
    json_path = out / "scan_snapshot.json"

    html_path.write_text(
        render_static_dashboard_html(entries, app_reports, today=today),
        encoding="utf-8",
    )

    lines = [
        "# Continuous Supply Chain Risk Register Summary",
        "",
        f"- **Generated (UTC):** `{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}`",
        f"- **Total Risks Tracked in Git (`/risk-register/`):** `{len(entries)}` "
        f"(Open: `{sum(1 for e in entries if e.status == 'Open')}`, "
        f"Accepted: `{sum(1 for e in entries if e.status == 'Accepted')}`, "
        f"Mitigated: `{sum(1 for e in entries if e.status == 'Mitigated')}`)",
        "",
        "## Deployment Policy Gate Verdict",
        "",
        "| Repository | Components | App Risk Score | Policy Max | Open Critical | Open CISA KEV | Gate |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | :--- |",
    ]
    for r in app_reports:
        lines.append(
            f"| `{r.repository}` | {r.total_components} ({r.transitive_components} transitive) | "
            f"**{r.application_risk_score:.1f}** | {r.policy_max_score:.1f} | "
            f"{r.critical_open_count} | {r.cisa_kev_open_count} | **{r.deployment_gate}** |"
        )

    lines.extend(
        [
            "",
            "## Active Risk Register Entries",
            "",
            "| Risk ID | Repo | CVE / Finding | Component | CVSS | EPSS | KEV | Inh → Res | Tier | Status | SLA Due |",
            "| :--- | :--- | :--- | :--- | ---: | ---: | :---: | ---: | :--- | :--- | :--- |",
        ]
    )
    for e in sorted(entries, key=lambda x: (-x.residual_risk_score, x.risk_id)):
        kev_str = "YES" if e.cisa_kev else "—"
        lines.append(
            f"| `{e.risk_id}` | `{e.repository}` | `{e.cve_id}` | `{e.affected_component}` | "
            f"{e.cvss_score:.1f} | {e.epss_probability * 100:.1f}% | {kev_str} | "
            f"{e.inherent_risk_score:.1f} → **{e.residual_risk_score:.1f}** | "
            f"`{e.risk_tier}` | `{e.status}` | `{e.sla_due_date}` |"
        )
    lines.append("")
    md_path.write_text("\n".join(lines), encoding="utf-8")

    payload = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "app_reports": [r.to_dict() for r in app_reports],
        "risk_register": [e.to_dict() for e in entries],
    }
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return {"html": html_path, "markdown": md_path, "json": json_path}
