"""case_manager.py — cases, timeline and reports (brief role 4: case management, storage and export).

Create/update cases, link and unlink alerts, add notes, rebuild the chronological
timeline (missing timestamps kept separately) and export the Technical Dossier and
Executive Brief. Implementation: core/database.py and core/reporting.py.
"""
from core.database import (  # noqa: F401
    add_note,
    attach_alerts_to_case,
    create_case,
    get_case,
    get_case_alerts,
    remove_alert_from_case,
    update_case,
)
from core.reporting import (  # noqa: F401
    alerts_to_csv,
    build_case_timeline,
    export_executive_brief_html,
    export_technical_dossier_html,
    export_technical_dossier_json,
    export_technical_dossier_md,
)
