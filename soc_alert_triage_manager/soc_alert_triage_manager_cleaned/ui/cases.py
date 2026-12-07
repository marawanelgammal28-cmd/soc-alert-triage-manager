"""Tab 3 — Incident Case Manager & Attack Timeline (FR-4, FR-5, SF-3, SF-6)."""
from __future__ import annotations

import base64
from typing import Any

import plotly.graph_objects as go
import streamlit as st

from case_manager import (add_note, alerts_to_csv, attach_alerts_to_case, build_case_timeline, export_executive_brief_html,
                          export_technical_dossier_html, export_technical_dossier_json, export_technical_dossier_md, get_case,
                          get_case_alerts, remove_alert_from_case, update_case)
from correlation_engine import calculate_case_risk_score
from database import get_alerts, get_cases, get_notes
from ui.actions import create_case_from_alerts, flash, refresh_case_score, utc_now
from ui.components import (badge, card, card_title, esc, fmt_time, html_block, humanize, note_card, section, severity_of, show_fig,
                           style_fig, table, tactic_name, technique_id)
from ui.settings import CASE_STATUSES, DB_PATH, NOTE_TYPES, PLAYBOOK_PATH, SEV_COLOR, SEV_ICON, TIER_COLOR

REPORTS = [
    # (key, title, mime type, file suffix)
    ("brief", "👔 Executive Incident Brief", "text/html", "executive_brief.html"),
    ("html", "🛠️ Technical Dossier (HTML)", "text/html", "technical_dossier.html"),
    ("md", "📄 Technical Dossier (Markdown)", "text/markdown", "technical_dossier.md"),
    ("json", "🧾 Technical Dossier (JSON)", "application/json", "technical_dossier.json"),
]


def alert_label(alert: dict[str, Any]) -> str:
    return f"{alert['alert_id']} · {humanize(alert.get('event_type'))} · {alert.get('host')}"


def render(has_alerts: bool, analyst: str, critical_assets: list[str]) -> None:
    render_new_case_form(analyst, critical_assets, expanded=has_alerts and not get_cases(DB_PATH))
    case_id = render_case_register(critical_assets)
    if not case_id:
        return
    case = get_case(case_id, DB_PATH)
    if not case:
        return
    alerts = get_case_alerts(case_id, DB_PATH)
    notes = get_notes("case", case_id, DB_PATH)
    risk = calculate_case_risk_score(alerts, critical_assets=critical_assets)

    render_case_header(case, risk, len(alerts), len(notes))
    render_score(case, risk)
    timeline, evidence, notes_tab, manage, reports = st.tabs(["🕒 Attack timeline", "🧩 Linked evidence", "📝 Case notes", "⚙️ Manage case", "📤 Reports"])
    with timeline:
        render_timeline(case_id)
    with evidence:
        render_evidence(case_id, alerts)
    with notes_tab:
        render_notes(case_id, notes, analyst)
    with manage:
        render_manage(case, alerts, analyst, critical_assets)
    with reports:
        render_reports(case_id, analyst)


# --- case list and creation (FR-4) -----------------------------------------------------
def render_new_case_form(analyst: str, critical_assets: list[str], expanded: bool) -> None:
    with st.expander("➕ Create a new incident case manually", expanded=expanded):
        unassigned = {a["alert_id"]: alert_label(a) for a in get_alerts(DB_PATH, unassigned_only=True)}
        if not unassigned:
            st.caption("All alerts are already linked to cases (or no alerts are loaded).")
            return
        with st.form("manual_case_creation"):
            left, right = st.columns([2, 1])
            title = left.text_input("Case title", value="Suspicious activity investigation")
            owner = right.text_input("Case owner", value=analyst)
            alert_ids = st.multiselect("Alerts to link", list(unassigned), format_func=unassigned.get)
            left, right = st.columns([1, 2])
            status = left.selectbox("Initial status", CASE_STATUSES)
            next_action = right.text_input("Next review action", value="Review linked alerts, validate scope, and document investigation findings.")
            if st.form_submit_button("Create incident case", type="primary"):
                if not title.strip() or not alert_ids:
                    st.warning("Give the case a title and select at least one alert.")
                else:
                    case_id = create_case_from_alerts(title, owner, status, next_action, alert_ids, analyst, critical_assets)
                    st.session_state["case_pick"] = case_id
                    flash(f"Created {case_id}.")
                    st.rerun()


def render_case_register(critical_assets: list[str]) -> str | None:
    """Table of all cases (highest risk first) and the case picker. Returns the chosen case ID."""
    cases = get_cases(DB_PATH)
    if not cases:
        st.info("No incident cases yet. Promote a suggested cluster on the Overview tab, or create one manually above.")
        return None
    rows = []
    for case in cases:
        tier = calculate_case_risk_score(get_case_alerts(case["case_id"], DB_PATH), critical_assets=critical_assets)["priority_tier"]
        rows.append({"Case": case["case_id"], "Title": case.get("title"), "Priority": tier, "Score": int(case.get("risk_score") or 0),
                     "Status": case.get("status"), "Owner": case.get("owner"), "Updated": case.get("updated_at")})
    rows.sort(key=lambda row: -row["Score"])
    section("Incident cases", f"{len(cases)} case(s) · highest risk first")
    table(rows, column_config={"Score": st.column_config.ProgressColumn("Score", min_value=0, max_value=100, format="%d")})

    ids = [row["Case"] for row in rows]
    if st.session_state.get("case_pick") not in ids:
        st.session_state["case_pick"] = ids[0]
    labels = {row["Case"]: f"{row['Case']} — {row['Title']} ({row['Priority']})" for row in rows}
    return st.selectbox("Open case", ids, key="case_pick", format_func=labels.get)


# --- case header and score (SF-3) ------------------------------------------------------
def render_case_header(case: dict[str, Any], risk: dict[str, Any], alert_count: int, note_count: int) -> None:
    tier = risk["priority_tier"]
    html_block(
        f'<div class="card"><div class="case-id">{esc(case["case_id"])}</div>'
        f'<div class="case-title">{esc(case.get("title"))}</div>'
        f'<div>{badge(tier, TIER_COLOR[tier], solid=True)}{badge(str(case.get("status") or "Open"), "#22D3EE")}'
        f'<span class="muted">👤 {esc(case.get("owner") or "Unassigned")} · {alert_count} alerts · {note_count} notes · '
        f'created {esc(fmt_time(case.get("created_at")))}</span></div>'
        f'<div class="muted" style="margin-top:.7rem">➡️ <b>Next review action:</b> {esc(case.get("next_review_action") or risk["next_review_action"])}</div></div>'
    )


def render_score(case: dict[str, Any], risk: dict[str, Any]) -> None:
    """Gauge for the score and a waterfall chart showing where every point comes from."""
    parts = risk["components"]
    color = TIER_COLOR[risk["priority_tier"]]
    gauge_col, waterfall_col = st.columns([1, 1.6])

    with gauge_col, card(380):
        card_title("Case priority score")
        gauge = go.Figure(go.Indicator(
            mode="gauge+number", value=risk["risk_score"], number=dict(suffix="/100", font=dict(size=40, color="#E6EDF7")),
            gauge=dict(axis=dict(range=[0, 100], tickvals=[0, 25, 50, 75, 100], tickcolor="#9CA3AF", tickfont=dict(size=10)), bar=dict(color=color, thickness=0.3),
                       bgcolor="rgba(0,0,0,0)", borderwidth=0,
                       steps=[dict(range=[0, 25], color="rgba(59,130,246,.15)"), dict(range=[25, 50], color="rgba(234,179,8,.15)"),
                              dict(range=[50, 75], color="rgba(249,115,22,.15)"), dict(range=[75, 100], color="rgba(239,68,68,.18)")]),
        ))
        style_fig(gauge, 250)
        gauge.update_layout(margin=dict(l=30, r=30, t=20, b=4))
        show_fig(gauge)
        st.caption(f"{risk['priority_tier']} · P1 ≥ 75 · P2 ≥ 50 · P3 ≥ 25")

    with waterfall_col, card(380):
        card_title("How the score is calculated — every point explained")
        matched_assets = ", ".join(parts["critical_asset_matches"])
        steps = [
            (f"Base severity ({parts['highest_severity']})", parts["severity_points"]),
            (f"Extra alerts ({max(0, parts['alert_count'] - 1)} × 5, max 20)", parts["additional_alert_points"]),
            (f"Multi-source diversity ({parts['distinct_source_count']} sensors)", parts["source_diversity_points"]),
            ("True-positive verification", parts["verification_points"]),
            ("Critical asset host" + (f" ({matched_assets})" if matched_assets else ""), parts["critical_asset_points"]),
        ]
        if parts["raw_total"] != parts["final_score"]:
            steps.append(("Clamp to 0–100", parts["final_score"] - parts["raw_total"]))
        names = [name for name, _ in steps] + ["Final score"]
        values = [points for _, points in steps] + [0]
        labels = [f"{points:+d}" for _, points in steps] + [str(parts["final_score"])]
        waterfall = go.Figure(go.Waterfall(
            orientation="h", measure=["relative"] * len(steps) + ["total"], y=names, x=values, text=labels,
            textposition="outside", cliponaxis=False, connector=dict(line=dict(color="#3A3A3A")),
            increasing=dict(marker=dict(color="#3B82F6")), decreasing=dict(marker=dict(color="#10B981")),
            totals=dict(marker=dict(color=color)),
        ))
        waterfall.update_yaxes(autorange="reversed")
        waterfall.update_xaxes(range=[0, 110])
        show_fig(style_fig(waterfall, 250))
        with st.expander("Formula text (as exported in reports)"):
            st.code(case.get("risk_breakdown") or risk["risk_breakdown"], language="text")


# --- timeline (FR-5) -----------------------------------------------------------------
def render_timeline(case_id: str) -> None:
    data = build_case_timeline(case_id, DB_PATH)
    ordered = data.get("timeline", [])
    gaps = data.get("warning_section", {}).get("records", [])

    tactics: list[str] = []
    for record in ordered:
        tactic = tactic_name(record.get("mitre_tactic")) if record.get("record_type") == "alert" else "Unmapped"
        if tactic != "Unmapped" and tactic not in tactics:
            tactics.append(tactic)
    if tactics:
        chain = '<span class="kc-arrow">→</span>'.join(f'<span class="kc">{esc(t)}</span>' for t in tactics)
        html_block(f'<div class="card-title">MITRE ATT&amp;CK kill-chain progression</div><div class="killchain">{chain}</div>')

    if gaps:
        chips = "".join(
            f'<div class="chip" style="margin-top:.4rem">{esc(r.get("record_id"))} · '
            f'{esc(humanize(r.get("event_type")) if r.get("record_type") == "alert" else "Note")} · raw: {esc(r.get("timestamp"))}</div>'
            for r in gaps)
        html_block(f'<div class="gap"><div class="gap-title">⚠️ Data gap — {len(gaps)} record(s) with missing or invalid timestamps</div>'
                   f'<div class="muted">Kept as evidence but left out of the chronology because their order cannot be proven.</div>{chips}</div>')

    if not ordered:
        st.info("No timestamp-verified records on this case yet.")
        return
    html_block('<div class="tl">' + "".join(timeline_item(record) for record in ordered) + "</div>")


def timeline_item(record: dict[str, Any]) -> str:
    if record.get("record_type") != "alert":
        return (f'<div class="tl-item tl-note"><span class="tl-dot" style="background:#8B5CF6"></span>'
                f'<div class="tl-time">{esc(record.get("sort_timestamp_utc"))} · {esc(record.get("record_id"))}</div>'
                f'<div class="tl-title">📝 Analyst note — {esc(record.get("analyst_name"))}</div>'
                f'<div class="tl-meta">{esc(record.get("summary"))}</div></div>')
    severity = str(record.get("severity") or "Medium").title()
    color = SEV_COLOR.get(severity, "#64748B")
    return (f'<div class="tl-item"><span class="tl-dot" style="background:{color}"></span>'
            f'<div class="tl-time">{esc(record.get("sort_timestamp_utc"))} · {esc(record.get("alert_id"))} · {esc(record.get("source"))}</div>'
            f'<div class="tl-title">{esc(humanize(record.get("event_type")))} {badge(severity, color)}{badge(tactic_name(record.get("mitre_tactic")), "#8B5CF6")}</div>'
            f'<div class="tl-meta">🖥️ {esc(record.get("host"))} · 👤 {esc(record.get("username"))} · 🌐 {esc(record.get("source_ip"))} · '
            f'verdict: {esc(record.get("classification"))}</div>'
            f'<div class="tl-meta" style="margin-top:.25rem">{esc(record.get("summary"))}</div></div>')


# --- evidence, notes and case management ------------------------------------------------
def render_evidence(case_id: str, alerts: list[dict[str, Any]]) -> None:
    if not alerts:
        st.info("No alerts are linked to this case.")
        return
    table([{
        "Alert": a["alert_id"],
        "Time (UTC)": a.get("timestamp") if int(a.get("timestamp_valid") or 0) else f"⚠️ {a.get('timestamp')}",
        "Event": humanize(a.get("event_type")), "Severity": f"{SEV_ICON[severity_of(a)]} {severity_of(a)}",
        "Verdict": a.get("classification"), "MITRE": technique_id(a.get("mitre_technique")) or "—",
        "Host": a.get("host"), "User": a.get("username"), "SHA-256": a.get("raw_hash_sha256") or a.get("sha256_hash"),
    } for a in alerts])
    st.download_button("⬇️ Linked alerts (CSV)", alerts_to_csv(alerts), file_name=f"{case_id}_alerts.csv", mime="text/csv")


def render_notes(case_id: str, notes: list[dict[str, Any]], analyst: str) -> None:
    with st.form(f"case_note_form_{case_id}", clear_on_submit=True):
        left, right = st.columns([1, 2])
        note_type = left.selectbox("Note type", NOTE_TYPES, format_func=lambda x: x.replace("_", " "))
        note_text = right.text_area("Case note", placeholder="Investigation activity, decisions, escalation…", height=90)
        if st.form_submit_button("📝 Save case note", type="primary"):
            if note_text.strip():
                add_note("case", case_id, analyst, note_text.strip(), utc_now(), DB_PATH, note_type=note_type)
                flash("Case note saved — it now appears in the attack timeline.")
                st.rerun()
            st.warning("Write a note before saving.")
    if not notes:
        st.caption("No case notes yet.")
    for note in notes:
        note_card(note)


def render_manage(case: dict[str, Any], alerts: list[dict[str, Any]], analyst: str, critical_assets: list[str]) -> None:
    case_id = case["case_id"]
    details, links = st.columns(2)

    with details, st.container(border=True):
        card_title("Case details")
        current = str(case.get("status") or "Open")
        statuses = CASE_STATUSES + ([current] if current not in CASE_STATUSES else [])
        with st.form(f"case_update_{case_id}"):
            status = st.selectbox("Status", statuses, index=statuses.index(current))
            owner = st.text_input("Owner", value=case.get("owner") or "")
            next_action = st.text_area("Next review action", value=case.get("next_review_action") or "")
            if st.form_submit_button("Update case", type="primary"):
                update_case(case_id, {"status": status, "owner": owner, "next_review_action": next_action, "updated_at": utc_now()}, DB_PATH, actor=analyst)
                flash(f"{case_id} updated.")
                st.rerun()

    with links, st.container(border=True):
        card_title("Link / unlink alerts")
        unassigned = {a["alert_id"]: alert_label(a) for a in get_alerts(DB_PATH, unassigned_only=True)}
        to_link = st.multiselect("Unassigned alerts", list(unassigned), format_func=unassigned.get, key=f"link_alerts_{case_id}")
        if to_link and st.button("🔗 Link selected alerts", key=f"link_button_{case_id}"):
            linked = attach_alerts_to_case(case_id, to_link, DB_PATH, actor=analyst)
            refresh_case_score(case_id, critical_assets, analyst)
            flash(f"Linked {linked} alert(s); risk score recalculated.")
            st.rerun()
        if alerts:
            to_unlink = st.selectbox("Linked alert", [a["alert_id"] for a in alerts], key=f"unlink_alert_{case_id}")
            if st.button("✂️ Unlink alert", key=f"unlink_button_{case_id}"):
                remove_alert_from_case(to_unlink, DB_PATH, case_id=case_id, actor=analyst)
                refresh_case_score(case_id, critical_assets, analyst)
                flash(f"{to_unlink} unlinked; risk score recalculated.")
                st.rerun()


# --- reports (SF-6) ---------------------------------------------------------------
def build_report(kind: str, case_id: str, analyst: str) -> str:
    """Every export is generated from the live database and logged in the audit trail."""
    if kind == "brief":
        return export_executive_brief_html(case_id, DB_PATH, actor=analyst, playbook_path=PLAYBOOK_PATH)
    if kind == "html":
        return export_technical_dossier_html(case_id, DB_PATH, actor=analyst)
    if kind == "md":
        return export_technical_dossier_md(case_id, DB_PATH, actor=analyst)
    return export_technical_dossier_json(case_id, DB_PATH, actor=analyst)


def render_reports(case_id: str, analyst: str) -> None:
    columns = st.columns(2)
    for index, (kind, title, mime, suffix) in enumerate(REPORTS):
        state_key = f"report_{kind}_{case_id}"
        with columns[index % 2], st.container(border=True):
            html_block(f'<div style="font-weight:740;font-size:1rem">{title}</div>')
            if st.button("Generate", key=f"generate_{state_key}", type="primary" if kind == "brief" else "secondary"):
                st.session_state[state_key] = build_report(kind, case_id, analyst)
            if state_key in st.session_state:
                st.download_button("⬇️ Download", st.session_state[state_key], file_name=f"{case_id}_{suffix}", mime=mime,
                                   key=f"download_{state_key}", type="primary")

    brief = st.session_state.get(f"report_brief_{case_id}")
    if brief:
        with st.expander("👁️ Preview executive brief", expanded=True):
            # A data: URL runs the preview in its own sandboxed origin, separate from the app.
            encoded = base64.b64encode(brief.encode("utf-8")).decode("ascii")
            st.iframe(f"data:text/html;base64,{encoded}", height=900)
