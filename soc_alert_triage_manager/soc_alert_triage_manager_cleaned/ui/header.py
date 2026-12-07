"""Top of the page: title bar, KPI command bar, messages and the first-run welcome panel."""
from __future__ import annotations

import streamlit as st

from database import get_alerts_with_sla, get_cases
from triage_logic import get_sla_summary
from ui.components import esc, html_block, kpi, severity_of
from ui.settings import DB_PATH

SHIELD_ICON = ('<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2" '
               'stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
               '<path d="M9 12l2 2 4-4"/></svg>')

def render_header(analyst: str, chain_ok: bool) -> None:
    chain_pill = ('<span class="pill"><span class="dot" style="background:#10B981"></span>Audit chain verified</span>' if chain_ok else
                  '<span class="pill" style="border-color:#EF4444;color:#FCA5A5"><span class="dot" style="background:#EF4444"></span>Audit chain BROKEN</span>')
    html_block(
        f'<div class="hero"><div class="hero-brand"><div class="hero-logo">{SHIELD_ICON}</div>'
        '<div><div class="hero-title">SOC Alert Triage &amp; Incident Case Manager</div>'
        '<div class="hero-sub">Tier-1 triage → Tier-2 correlation → executive-ready incident reporting</div></div></div>'
        '<div class="pills"><span class="pill"><span class="dot" style="background:#22D3EE"></span>Offline mode</span>'
        f'<span class="pill">🧪 Synthetic data</span>{chain_pill}<span class="pill">👤 {esc(analyst)}</span></div></div>'
    )


def render_kpi_bar(refresh_seconds: int | None = None) -> None:
    """The six headline numbers above every tab. Refreshes itself on the automatic timer."""
    st.fragment(run_every=refresh_seconds)(_kpi_bar)()


def _kpi_bar() -> None:
    alerts = get_alerts_with_sla(DB_PATH)
    cases = get_cases(DB_PATH)
    sla = get_sla_summary(alerts)
    unclassified = sum((a.get("classification") or "Unclassified") == "Unclassified" for a in alerts)
    true_positives = sum(a.get("classification") == "True Positive" for a in alerts)
    high_or_critical = sum(severity_of(a) in {"Critical", "High"} for a in alerts)
    open_cases = sum(str(c.get("status") or "Open") not in {"Closed", "Resolved"} for c in cases)
    p1_cases = sum(int(c.get("risk_score") or 0) >= 75 for c in cases)
    html_block(
        '<div class="kpi-grid">'
        + kpi("Total alerts", len(alerts), f"{high_or_critical} high / critical", "#3B82F6")
        + kpi("Triage queue", unclassified, "awaiting classification", "#94A3B8")
        + kpi("True positives", true_positives, "confirmed malicious", "#EF4444")
        + kpi("Open cases", open_cases, f"{len(cases)} total", "#22D3EE")
        + kpi("P1 critical cases", p1_cases, "risk score ≥ 75", "#F97316")
        + kpi("SLA breached", sla["Breached"], f"{sla['At Risk']} at risk · {sla['On Track']} on track", "#F59E0B")
        + "</div>"
    )


def render_messages() -> None:
    """Confirmation messages and import results from the previous action."""
    if "flash" in st.session_state:
        st.success(st.session_state.pop("flash"))

    for result in st.session_state.pop("last_ingestion_results", []):
        name = result.get("file_name") or "file"
        if not result.get("success"):
            st.error(f"**Import rejected — {name}.** {result.get('error') or 'The file could not be imported.'}  \n"
                     "Nothing was written to the database; existing evidence is unchanged.", icon="🚫")
            continue
        st.success(f"**Imported {result.get('imported_count', 0)} of {result.get('total_records', 0)} records from {name}.** "
                   f"Duplicates skipped: {result.get('skipped_count', 0)}. Every record was SHA-256 fingerprinted and MITRE-tagged.", icon="✅")
        with st.expander("Data quality summary"):
            cols = st.columns(6)
            cols[0].metric("Valid rows", result.get("valid_rows", 0))
            cols[1].metric("Imported", result.get("imported_count", 0))
            cols[2].metric("Duplicates", result.get("skipped_count", 0))
            cols[3].metric("Blank fields", result.get("blank_optional_field_count", 0))
            cols[4].metric("Bad timestamps", result.get("malformed_timestamp_count", 0))
            cols[5].metric("Bad IPs", result.get("invalid_ip_count", 0))
            for warning in result.get("data_quality_warnings") or []:
                st.caption(f"⚠️ {warning}")


def render_welcome() -> None:
    """Compact empty state shown until the first alerts are imported."""
    html_block(
        '<div class="welcome"><h3>Welcome to your SOC workbench</h3>'
        '<div class="muted">No alerts are loaded. Generate sample alerts or upload a CSV/JSON file from Data intake.</div>'
        '</div>'
    )
