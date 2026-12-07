"""SOC Alert Triage & Incident Case Manager — main Streamlit dashboard.

Run with:  streamlit run app.py

How the project fits together (module names follow the project brief):

    app.py                 this file: page layout and the four workspace tabs
    ingestion.py           CSV/JSON validation, UTC timestamps, SHA-256 hashing, MITRE tagging
    database.py            SQLite: alerts, cases, case_alerts, notes, audit_log (hash-chained)
    correlation_engine.py  alert clustering, entity pivot, risk score, MITRE playbooks
    triage_logic.py        alert filters and SLA timers
    case_manager.py        cases, timeline and report exports
    ui/                    one file per tab, plus shared styling and helpers
    core/                  the implementation behind the five modules above

Everything runs offline on synthetic data. Nothing is ever blocked or isolated
automatically: the analyst makes every decision.
"""
from __future__ import annotations

import os

os.environ.setdefault("STREAMLIT_BROWSER_GATHER_USAGE_STATS", "false")

import streamlit as st

from database import get_alerts_with_sla, init_db, verify_audit_chain
from ui import audit, cases, overview, triage
from ui.actions import refresh_all_case_scores
from ui.components import load_css
from ui.header import render_header, render_kpi_bar, render_messages, render_welcome
from ui.settings import DB_PATH
from ui.sidebar import render_sidebar

st.set_page_config(page_title="SOC Alert Triage & Incident Case Manager", page_icon="🛡️",
                   layout="wide", initial_sidebar_state="expanded")
load_css()
init_db(DB_PATH)

# 1. Sidebar: analyst identity and data intake.
analyst, critical_assets, refresh_seconds = render_sidebar()

# 2. Load the current state from SQLite.
refresh_all_case_scores(critical_assets)
alerts = get_alerts_with_sla(DB_PATH)
audit_chain = verify_audit_chain(DB_PATH)

# 3. Header, KPI command bar and messages from the last action.
render_header(analyst, audit_chain["valid"])
render_kpi_bar(refresh_seconds)
render_messages()
if not alerts:
    render_welcome()

# 4. The four workspaces required by the brief.
tab_overview, tab_triage, tab_cases, tab_audit = st.tabs([
    "📊 SOC Executive Overview & KPIs",
    "🔎 Alert Triage & Entity Inspector",
    "📁 Incident Case Manager & Attack Timeline",
    "🧾 Audit Log & Data Health",
])
with tab_overview:
    overview.render(bool(alerts), analyst, critical_assets, refresh_seconds)
with tab_triage:
    triage.render(alerts, analyst, critical_assets)
with tab_cases:
    cases.render(bool(alerts), analyst, critical_assets)
with tab_audit:
    audit.render(alerts, audit_chain)
