"""database.py — SQLite storage layer (brief role 4: case management, storage and export).

Five tables: alerts, cases, case_alerts, notes, audit_log. Every change is written
to an append-only, SHA-256 hash-chained audit log. Implementation: core/database.py.
"""
from core.database import (  # noqa: F401
    DEFAULT_DB_PATH,
    SLA_TARGET_MINUTES,
    add_note,
    attach_alerts_to_case,
    calculate_sla_metrics,
    create_case,
    get_alert,
    get_alerts,
    get_alerts_with_sla,
    get_audit_logs,
    get_case,
    get_case_alerts,
    get_cases,
    get_connection,
    get_notes,
    get_sla_summary,
    init_db,
    log_action,
    remove_alert_from_case,
    reset_operational_data,
    update_alert,
    update_case,
    verify_audit_chain,
)
