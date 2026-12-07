"""Compact sidebar for analyst identity and alert intake."""
from __future__ import annotations

import streamlit as st

from ingestion import ingest_uploaded_bytes
from ui.actions import generate_new_dataset, parse_critical_assets
from ui.components import html_block
from ui.settings import DB_PATH, DEFAULT_CRITICAL_ASSETS

# Analytics refresh remains automatic, without a refresh control in the sidebar.
REFRESH_SECONDS = 30


def render_sidebar() -> tuple[str, list[str], int]:
    """Draw the sidebar and return the active analyst, critical assets and refresh interval."""
    st.session_state.setdefault("analyst_name", "SOC Analyst")

    with st.sidebar:
        html_block(
            '<div style="display:flex;align-items:center;gap:.6rem;margin:.2rem 0 .8rem">'
            '<span style="font-size:1.4rem">🛡️</span>'
            '<div><div style="font-weight:780;font-size:1.02rem">SOC Workbench</div>'
            '<div class="muted">Tier-1 triage · Tier-2 correlation</div></div></div>'
        )

        html_block('<div class="sb-title">Analyst</div>')
        analyst = st.text_input("Active analyst name", key="analyst_name").strip() or "SOC Analyst"

        html_block('<div class="sb-title">Data intake</div>')
        if st.button("＋ Generate sample alerts", type="primary", width="stretch"):
            generate_new_dataset(analyst)
            st.rerun()

        if "generated_dataset" in st.session_state:
            name, csv_text = st.session_state["generated_dataset"]
            st.download_button(
                f"⬇️ Download {name}", csv_text, file_name=name,
                mime="text/csv", width="stretch",
            )

        uploads = st.file_uploader(
            "Upload alert files", type=["csv", "json"], accept_multiple_files=True,
        )
        if uploads and st.button("Import uploaded file(s)", width="stretch"):
            st.session_state["last_ingestion_results"] = [
                ingest_uploaded_bytes(item.name, item.getvalue(), DB_PATH, actor=analyst)
                for item in uploads
            ]
            st.rerun()

    critical_assets = parse_critical_assets(DEFAULT_CRITICAL_ASSETS)
    return analyst, critical_assets, REFRESH_SECONDS
