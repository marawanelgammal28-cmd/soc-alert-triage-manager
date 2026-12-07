"""Actions shared by several screens (create a case, load data, keep scores current).

The database layer already writes an audit entry (with old and new values) for
every insert/update, so these helpers only add audit entries for analyst actions
the database cannot see, such as an entity pivot or a cluster promotion.
"""
from __future__ import annotations

import csv
import io
import re
from datetime import datetime, timezone
from typing import Any

import streamlit as st

from case_manager import create_case, get_case, get_case_alerts, update_case
from correlation_engine import calculate_case_risk_score
from database import get_alert, get_cases, log_action
from ingestion import generate_random_dataset, ingest_records
from ui.settings import DB_PATH


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def flash(message: str) -> None:
    """Show a green confirmation message after the next rerun."""
    st.session_state["flash"] = message


def record_audit(analyst: str, action: str, target_id: str, details: Any) -> None:
    log_action(analyst or "SOC Analyst", action, target_id, details, utc_now(), DB_PATH)


def parse_critical_assets(text: str) -> list[str]:
    """'DC-01, FIN-SRV-01' -> ['DC-01', 'FIN-SRV-01'] (duplicates removed)."""
    return list(dict.fromkeys(item.strip() for item in str(text or "").split(",") if item.strip()))


# --- data intake -------------------------------------------------------------------
def generate_new_dataset(analyst: str) -> None:
    """Create a brand-new random synthetic dataset and import it."""
    records = generate_random_dataset()
    name = f"generated_{records[0]['alert_id'][4:16]}.csv"
    st.session_state["last_ingestion_results"] = [ingest_records(records, DB_PATH, file_name=name, actor=analyst)]
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(records[0]))
    writer.writeheader()
    writer.writerows(records)
    st.session_state["generated_dataset"] = (name, buffer.getvalue())  # offered as a download in the sidebar



# --- cases -----------------------------------------------------------------------
def next_case_id() -> str:
    """Case IDs follow the brief's format: INC-YYYY-NNN."""
    year = datetime.now(timezone.utc).year
    highest = 0
    for case in get_cases(DB_PATH):
        match = re.fullmatch(rf"INC-{year}-(\d{{3,}})", str(case.get("case_id") or ""))
        if match:
            highest = max(highest, int(match.group(1)))
    return f"INC-{year}-{highest + 1:03d}"


def refresh_case_score(case_id: str, critical_assets: list[str], analyst: str = "SOC Analyst") -> None:
    """Recalculate a case's score after its alerts or the critical-asset list change."""
    case = get_case(case_id, DB_PATH)
    if not case:
        return
    result = calculate_case_risk_score(get_case_alerts(case_id, DB_PATH), critical_assets=critical_assets)
    changes: dict[str, Any] = {}
    if int(case.get("risk_score") or 0) != result["risk_score"]:
        changes["risk_score"] = result["risk_score"]
    if (case.get("risk_breakdown") or "") != result["risk_breakdown"]:
        changes["risk_breakdown"] = result["risk_breakdown"]
    if not str(case.get("next_review_action") or "").strip():  # never overwrite the analyst's own text
        changes["next_review_action"] = result["next_review_action"]
    if changes:
        changes["updated_at"] = utc_now()
        update_case(case_id, changes, DB_PATH, actor=analyst)


def refresh_all_case_scores(critical_assets: list[str]) -> None:
    for case in get_cases(DB_PATH):
        refresh_case_score(str(case["case_id"]), critical_assets)


def create_case_from_alerts(title: str, owner: str, status: str, next_action: str,
                            alert_ids: list[str], analyst: str, critical_assets: list[str]) -> str:
    """Create an incident case, link the alerts and store its risk score. Returns the case ID."""
    case_id = next_case_id()
    alerts = [alert for alert in (get_alert(alert_id, DB_PATH) for alert_id in alert_ids) if alert]
    risk = calculate_case_risk_score(alerts, critical_assets=critical_assets)
    create_case(
        {
            "case_id": case_id,
            "title": title.strip(),
            "owner": owner.strip() or analyst,
            "status": status,
            "risk_score": risk["risk_score"],
            "risk_breakdown": risk["risk_breakdown"],
            "created_at": utc_now(),
            "updated_at": utc_now(),
            "next_review_action": next_action.strip() or risk["next_review_action"],
        },
        alert_ids,
        DB_PATH,
        actor=analyst,
    )
    refresh_case_score(case_id, critical_assets, analyst)
    return case_id
