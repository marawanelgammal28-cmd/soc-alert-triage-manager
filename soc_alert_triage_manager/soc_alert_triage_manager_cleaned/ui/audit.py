"""Tab 4 — Audit Log & Data Health (SF-5)."""
from __future__ import annotations

import json
from typing import Any

import pandas as pd
import streamlit as st

from database import get_audit_logs
from ingestion import OPTIONAL_COLUMNS
from ui.components import esc, html_block, section, table
from ui.settings import DB_PATH

AUDIT_COLUMNS = {"log_id": "#", "timestamp": "Timestamp", "analyst_name": "Analyst", "action": "Action", "entity_type": "Entity",
                 "entity_id": "ID", "old_value": "Old value", "new_value": "New value", "entry_hash": "Entry hash"}


def render(alerts: list[dict[str, Any]], chain: dict[str, Any]) -> None:
    render_integrity(chain)
    render_data_health(alerts)
    render_audit_trail()


def render_integrity(chain: dict[str, Any]) -> None:
    if chain["valid"]:
        html_block(f'<div class="integrity ok"><div class="integrity-icon">🔐</div><div>'
                   f'<div class="integrity-t">Audit trail intact — {chain["checked"]} events verified</div>'
                   '<div class="integrity-d">Every entry is SHA-256 hash-chained to the previous one and the table is append-only.</div></div></div>')
    else:
        html_block(f'<div class="integrity bad"><div class="integrity-icon">🚨</div><div>'
                   f'<div class="integrity-t">Audit integrity check FAILED at log {esc(chain.get("failed_log_id"))}</div>'
                   f'<div class="integrity-d">{esc(chain["reason"])}</div></div></div>')


def quality_issues(alert: dict[str, Any]) -> list[str]:
    """List the data-quality problems of one alert (empty list = clean)."""
    try:
        raw = json.loads(alert.get("raw_record_json") or alert.get("raw_json") or "{}")
    except json.JSONDecodeError:
        raw = {}
    # Only optional fields count as "blank"; a missing timestamp is reported as its own issue.
    blank = [field for field in OPTIONAL_COLUMNS if not str(raw.get(field) or "").strip()]
    issues = []
    if int(alert.get("timestamp_valid") or 0) != 1:
        issues.append("Missing / invalid timestamp")
    if blank:
        issues.append("Blank: " + ", ".join(blank))
    if int(alert.get("source_ip_valid", 1) or 0) != 1:
        issues.append("Malformed IP")
    return issues


def render_data_health(alerts: list[dict[str, Any]]) -> None:
    section("Data health")
    rows = []
    for alert in alerts:
        issues = quality_issues(alert)
        if issues:
            rows.append({"Alert": alert.get("alert_id"), "Raw timestamp": alert.get("timestamp_raw"), "Host": alert.get("host"),
                         "User": alert.get("username"), "Source IP": alert.get("source_ip"), "Issues": "; ".join(issues)})
    all_issues = " ".join(row["Issues"] for row in rows)
    clean = round(100 * (1 - len(rows) / len(alerts))) if alerts else 100

    cols = st.columns(5)
    cols[0].metric("Evidence records", len(alerts))
    cols[1].metric("Clean records", f"{clean}%")
    cols[2].metric("Bad timestamps", all_issues.count("Missing / invalid timestamp"))
    cols[3].metric("Blank fields", all_issues.count("Blank:"))
    cols[4].metric("Bad IPs", all_issues.count("Malformed IP"))
    if rows:
        table(rows)
    elif alerts:
        st.success("No data-quality issues detected in the imported records.")


def render_audit_trail() -> None:
    section("Analyst audit trail")
    events = get_audit_logs(DB_PATH, limit=5000)
    left, right = st.columns([2, 1])
    search = left.text_input("Search audit trail", placeholder="analyst, action, alert or case ID…").strip().casefold()
    actions = right.multiselect("Actions", sorted({str(e.get("action")) for e in events}))

    if search:
        events = [e for e in events if search in " ".join(str(e.get(k) or "") for k in ("timestamp", "actor", "action", "target_id", "details")).casefold()]
    if actions:
        events = [e for e in events if str(e.get("action")) in actions]
    st.caption(f"{len(events)} event(s)")
    if not events:
        st.info("No audit events match the search.")
        return
    frame = pd.DataFrame(events)
    columns = [c for c in AUDIT_COLUMNS if c in frame.columns]
    st.dataframe(frame[columns].rename(columns=AUDIT_COLUMNS), width="stretch", hide_index=True, height=460)
