"""Tab 2 — Alert Triage & Entity Inspector (FR-2, FR-3, SF-2, SF-4)."""
from __future__ import annotations

import json
from datetime import date, datetime
from typing import Any

import streamlit as st

from case_manager import add_note
from correlation_engine import get_entity_blast_radius, load_playbooks, lookup_playbook
from database import get_alert, get_notes, update_alert
from triage_logic import evaluate_sla, filter_alerts
from ui.actions import flash, record_audit, refresh_case_score, utc_now
from ui.components import (badge, esc, fmt_time, html_block, humanize, is_real, note_card, section, severity_of, table,
                           technique_id)
from ui.settings import (ALERT_STATUSES, CLASS_COLOR, CLASS_ICON, CLASSIFICATIONS, DB_PATH, NOTE_TYPES, PLAYBOOK_PATH,
                         SEV_COLOR, SEV_ICON, SEVERITIES, SLA_COLOR, SLA_ICON)

# Keep triage filter keys local to the triage workspace. The sidebar no longer owns filters.
FILTER_KEYS = ("f_search", "f_host", "f_user", "f_ip", "f_sev", "f_class", "f_status", "f_dates")


def render(alerts: list[dict[str, Any]], analyst: str, critical_assets: list[str]) -> None:
    if not alerts:
        st.info("Load alerts to start triaging.")
        return
    matches = render_filters(alerts)
    queue_col, inspector_col = st.columns([1.25, 1], gap="large")
    with queue_col:
        render_queue(matches)
    with inspector_col:
        render_inspector(matches, analyst, critical_assets)


# --- filters (FR-2) ---------------------------------------------------------------
def clear_filters() -> None:
    for key in FILTER_KEYS:
        st.session_state.pop(key, None)


def options(alerts: list[dict[str, Any]], field: str) -> list[str]:
    return ["All"] + sorted({str(a.get(field)) for a in alerts if is_real(a.get(field))})


def render_filters(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Draw the filter panel and return the alerts that match every filter."""
    with st.container(border=True):
        title, button = st.columns([5, 1])
        title.markdown('<div class="card-title" style="margin-top:.4rem">🔍 Filter the alert queue — all filters combine</div>', unsafe_allow_html=True)
        button.button("Clear filters", on_click=clear_filters, width="stretch")

        row1 = st.columns([2, 1, 1, 1])
        keyword = row1[0].text_input("Keyword", key="f_search", placeholder="Alert ID, event, description, host, user, IP…")
        host = row1[1].selectbox("Host", options(alerts, "host"), key="f_host")
        user = row1[2].selectbox("Username", options(alerts, "username"), key="f_user")
        source_ip = row1[3].selectbox("Source IP", options(alerts, "source_ip"), key="f_ip")

        row2 = st.columns([1, 1, 1, 2])
        severity = row2[0].selectbox("Severity", ["All"] + SEVERITIES, key="f_sev")
        classification = row2[1].selectbox("Classification", ["All"] + CLASSIFICATIONS, key="f_class")
        status = row2[2].selectbox("Status", ["All"] + sorted({str(a.get("status") or "New") for a in alerts}), key="f_status")
        date_from, date_to = date_range_filter(alerts, row2[3])

    matches = filter_alerts(
        alerts, keyword=keyword, host=host, username=user, source_ip=source_ip,
        severity=None if severity == "All" else severity,
        classification=None if classification == "All" else classification,
        status=None if status == "All" else status,
        date_from=date_from, date_to=date_to,
    )
    counters = st.columns(4)
    counters[0].metric("Matching alerts", f"{len(matches)} / {len(alerts)}")
    counters[1].metric("High / Critical", sum(severity_of(a) in {"High", "Critical"} for a in matches))
    counters[2].metric("Unclassified", sum((a.get("classification") or "Unclassified") == "Unclassified" for a in matches))
    counters[3].metric("SLA breaches", sum(a.get("sla_status") == "Breached" for a in matches))
    return matches


def date_range_filter(alerts: list[dict[str, Any]], column: Any) -> tuple[date | None, date | None]:
    """Date picker limited to the data. The full range means 'no date filter', so alerts
    with missing timestamps stay visible until the analyst narrows the range."""
    days = sorted({datetime.fromisoformat(str(a["timestamp"])[:19]).date() for a in alerts if int(a.get("timestamp_valid") or 0) == 1})
    if not days:
        return None, None
    first, last = days[0], days[-1]
    picked = column.date_input("Date range (UTC)", value=(first, last), min_value=first, max_value=last, key="f_dates",
                               help="Narrowing the range hides alerts whose timestamp is missing or invalid.")
    picked = list(picked) if isinstance(picked, (tuple, list)) else [picked]
    start = picked[0] if picked else None
    end = picked[1] if len(picked) > 1 else start
    if (start, end) == (first, last):
        return None, None
    return start, end


# --- queue -------------------------------------------------------------------------
def render_queue(matches: list[dict[str, Any]]) -> None:
    section("Alert queue")
    if not matches:
        st.info("No alerts match these filters. Try *Clear filters*.")
        return
    rows = [{
        "Alert": a["alert_id"],
        "Time (UTC)": str(a.get("timestamp"))[5:16].replace("T", " ") if int(a.get("timestamp_valid") or 0) else "⚠️ invalid",
        "Severity": f"{SEV_ICON[severity_of(a)]} {severity_of(a)}",
        "Event": humanize(a.get("event_type")),
        "Host": a.get("host"),
        "User": a.get("username"),
        "Verdict": f"{CLASS_ICON.get(a.get('classification') or 'Unclassified', '⚪')} {a.get('classification') or 'Unclassified'}",
        "Status": a.get("status"),
        "SLA": f"{SLA_ICON.get(a.get('sla_status'), '')} {a.get('sla_status')}",
        "Case": a.get("case_id") or "—",
    } for a in matches]
    widths = {"Alert": "medium", "Time (UTC)": "small", "Severity": 105, "Event": "medium", "Host": "small",
              "User": "small", "Verdict": "small", "Status": "small", "SLA": "small", "Case": "small"}
    event = table(rows, height=560, on_select="rerun", selection_mode="single-row", key="alert_queue_table",
                  column_config={name: st.column_config.Column(width=width) for name, width in widths.items()})
    selected_rows = event.selection.rows if event and event.selection else []
    clicked = matches[selected_rows[0]]["alert_id"] if selected_rows and selected_rows[0] < len(matches) else None
    # Only react to a *new* click, so the inspector dropdown still works on its own.
    if clicked and clicked != st.session_state.get("_last_clicked_alert"):
        st.session_state["inspector_alert_id"] = clicked
    st.session_state["_last_clicked_alert"] = clicked


# --- inspector (FR-3) -----------------------------------------------------------------
def render_inspector(matches: list[dict[str, Any]], analyst: str, critical_assets: list[str]) -> None:
    section("Alert inspector")
    if not matches:
        return
    ids = [a["alert_id"] for a in matches]
    if st.session_state.get("inspector_alert_id") not in ids:
        st.session_state["inspector_alert_id"] = ids[0]
    labels = {a["alert_id"]: f"{a['alert_id']} · {humanize(a.get('event_type'))}" for a in matches}
    alert_id = st.selectbox("Inspecting", ids, key="inspector_alert_id", format_func=labels.get, label_visibility="collapsed")
    alert = get_alert(alert_id, DB_PATH)
    if not alert:
        return

    render_alert_card(alert)
    entities, playbook, decision, evidence = st.tabs(["🧭 Pivot", "🎯 MITRE", "✅ Decide", "🔐 Evidence"])
    with entities:
        render_pivot(alert, analyst)
    with playbook:
        render_playbook(alert)
    with decision:
        render_decision(alert, analyst, critical_assets)
    with evidence:
        render_evidence(alert)


def render_alert_card(alert: dict[str, Any]) -> None:
    severity = severity_of(alert)
    verdict = alert.get("classification") or "Unclassified"
    sla = evaluate_sla(alert)
    timing = f"target {sla['target_minutes']} min · due {fmt_time(sla['due_at'])}"
    if sla["status"] in {"On Track", "At Risk"}:
        timing += f" · {sla['remaining_minutes']} min left"
    if sla["first_response_at"]:
        timing += f" · first response {fmt_time(sla['first_response_at'])}"
    html_block(
        f'<div class="card"><div class="alert-head"><div><div class="alert-id">{esc(alert["alert_id"])} · {esc(alert.get("source"))}</div>'
        f'<div class="alert-title">{esc(humanize(alert.get("event_type")))}</div></div>'
        f'<div>{badge(severity, SEV_COLOR[severity], solid=True)}{badge(verdict, CLASS_COLOR.get(verdict, "#64748B"))}'
        f'{badge(str(alert.get("status") or "New"), "#94A3B8")}</div></div>'
        f'<div class="desc">{esc(alert.get("description") or "No description recorded.")}</div>'
        f'<div style="margin-top:.5rem">{badge("SLA " + sla["status"], SLA_COLOR[sla["status"]])}<span class="muted">{esc(timing)}</span></div></div>'
    )


def render_pivot(alert: dict[str, Any], analyst: str) -> None:
    """SF-4: one click on a host, user or IP shows every alert connected to it."""
    entities = [("host", "🖥️ Host", alert.get("host")), ("user", "👤 User", alert.get("username")), ("ip", "🌐 IP", alert.get("source_ip"))]
    for kind, label, value in entities:
        key = f"pivot_{kind}_{alert['alert_id']}"
        if not is_real(value):
            html_block(f'<div class="chip">{esc(label)} · Not recorded</div>')
        elif st.button(f"{label}: {value}", key=key, width="stretch"):
            st.session_state["last_blast_radius"] = {"source": alert["alert_id"], **get_entity_blast_radius(kind, str(value), DB_PATH)}
            record_audit(analyst, "PIVOT_ENTITY", alert["alert_id"], {"entity_type": kind, "entity_value": value})

    blast = st.session_state.get("last_blast_radius")
    if not blast or blast.get("source") != alert["alert_id"]:
        return
    counts = st.columns(3)
    counts[0].metric("Related alerts", len(blast.get("alerts", [])))
    counts[1].metric("Hosts touched", len(blast.get("related_hosts", [])))
    counts[2].metric("Accounts touched", len(blast.get("related_users", [])))
    html_block(f'<div class="muted">Pivot: <b>{esc(blast.get("entity_type"))} = {esc(blast.get("entity_value"))}</b></div>'
               + "".join(f'<span class="chip">🖥️ {esc(h)}</span>' for h in blast.get("related_hosts", []))
               + "".join(f'<span class="chip">👤 {esc(u)}</span>' for u in blast.get("related_users", [])))
    table([{
        "Alert": a.get("alert_id"), "Time (UTC)": a.get("timestamp"), "Event": humanize(a.get("event_type")),
        "Host": a.get("host"), "User": a.get("username"), "IP": a.get("source_ip"), "Case": a.get("case_id") or "—",
    } for a in sorted(blast.get("alerts", []), key=lambda x: str(x.get("timestamp")))])


def render_playbook(alert: dict[str, Any]) -> None:
    """SF-2: MITRE mapping and the 3-step false-positive checklist from the local knowledge base."""
    playbook = lookup_playbook(load_playbooks(PLAYBOOK_PATH), alert.get("event_type"))
    html_block(
        '<div class="mitre">'
        f'<div class="mitre-box"><div class="mitre-k">Tactic</div><div class="mitre-v">{esc(alert.get("mitre_tactic") or "Unmapped")}</div></div>'
        f'<div class="mitre-box"><div class="mitre-k">Technique {esc(technique_id(alert.get("mitre_technique")))}</div>'
        f'<div class="mitre-v">{esc(alert.get("mitre_technique") or "Unmapped")}</div></div></div>'
    )
    checks = playbook.get("false_positive_checks", [])
    if checks:
        st.markdown("**Analyst verification checklist** — rule out a false positive before deciding")
        done = sum(st.checkbox(f"Step {n}: {check}", key=f"fpcheck_{alert['alert_id']}_{n}") for n, check in enumerate(checks, start=1))
        st.progress(done / len(checks), text=f"{done} of {len(checks)} checks completed")
    else:
        st.info("No local playbook is mapped for this event type.")
    if playbook.get("containment_steps"):
        st.markdown("**Recommended containment (advisory)**")
        st.markdown("\n".join(f"- {step}" for step in playbook["containment_steps"]))


def render_decision(alert: dict[str, Any], analyst: str, critical_assets: list[str]) -> None:
    """FR-3: save classification, severity and status, and add timestamped notes."""
    alert_id = alert["alert_id"]
    verdict = alert.get("classification") or "Unclassified"
    status = alert.get("status") or "New"
    verdicts = CLASSIFICATIONS + ([verdict] if verdict not in CLASSIFICATIONS else [])
    statuses = ALERT_STATUSES + ([status] if status not in ALERT_STATUSES else [])

    with st.form(f"alert_update_{alert_id}"):
        new_verdict = st.radio("Verdict", verdicts, index=verdicts.index(verdict), horizontal=True)
        left, right = st.columns(2)
        new_severity = left.selectbox("Analyst severity", SEVERITIES, index=SEVERITIES.index(severity_of(alert)))
        new_status = right.selectbox("Workflow status", statuses, index=statuses.index(status))
        if st.form_submit_button("💾 Save triage decision", type="primary", width="stretch"):
            update_alert(alert_id, {"classification": new_verdict, "current_severity": new_severity, "status": new_status}, DB_PATH, actor=analyst)
            if alert.get("case_id"):
                refresh_case_score(str(alert["case_id"]), critical_assets, analyst)
            flash(f"Triage decision for {alert_id} saved and written to the audit trail.")
            st.rerun()

    with st.form(f"alert_note_{alert_id}", clear_on_submit=True):
        left, right = st.columns([1, 2])
        note_type = left.selectbox("Note type", NOTE_TYPES, format_func=lambda x: x.replace("_", " "))
        note_text = right.text_area("Analyst note", placeholder="Evidence reviewed, validation steps, outcome…", height=90)
        if st.form_submit_button("📝 Add timestamped note", width="stretch"):
            if note_text.strip():
                add_note("alert", alert_id, analyst, note_text.strip(), utc_now(), DB_PATH, note_type=note_type)
                flash(f"Note added to {alert_id}.")
                st.rerun()
            st.warning("Write a note before saving.")


def render_evidence(alert: dict[str, Any]) -> None:
    st.markdown("**SHA-256 evidence fingerprint** of the original raw record")
    st.code(alert.get("raw_hash_sha256") or alert.get("sha256_hash") or "No hash available", language="text")
    valid = "yes" if int(alert.get("timestamp_valid") or 0) else "no"
    html_block(f'<div class="muted">Original timestamp: <code>{esc(alert.get("timestamp_raw"))}</code> · '
               f'Normalised: <code>{esc(alert.get("timestamp"))}</code> · Valid: {valid}</div>')
    with st.expander("Original raw record (unchanged)"):
        try:
            st.json(json.loads(alert.get("raw_record_json") or alert.get("raw_json") or "{}"))
        except json.JSONDecodeError:
            st.code(alert.get("raw_record_json") or "Raw record unavailable")
    notes = get_notes("alert", alert["alert_id"], DB_PATH)
    st.markdown(f"**Analyst notes ({len(notes)})**")
    if not notes:
        st.caption("No notes yet — add one in the Triage decision tab.")
    for note in notes:
        note_card(note)
