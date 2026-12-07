"""Shared paths, option lists and colours used across the UI."""
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_ROOT / "data"
DB_PATH = PROJECT_ROOT / "soc_triage.db"
PLAYBOOK_PATH = PROJECT_ROOT / "knowledge_base" / "mitre_playbooks.json"
DEMO_DATASET = DATA_DIR / "synthetic_alerts.csv"
MALFORMED_DEMO = DATA_DIR / "malformed_alerts_demo.csv"
DEFAULT_CRITICAL_ASSETS = "FIN-SRV-01, DC-01, DB-PROD-01"

SEVERITIES = ["Critical", "High", "Medium", "Low"]
CLASSIFICATIONS = ["Unclassified", "True Positive", "False Positive", "Needs Review"]
ALERT_STATUSES = ["New", "In Progress", "Escalated", "Closed"]
CASE_STATUSES = ["Open", "In Progress", "Escalated", "Resolved", "Closed"]
NOTE_TYPES = ["Triage_Finding", "Escalation", "Containment_Advice"]
SLA_STATES = ["On Track", "At Risk", "Breached", "Met"]

# One colour language everywhere: red = worst, blue = lowest.
SEV_COLOR = {"Critical": "#EF4444", "High": "#F97316", "Medium": "#EAB308", "Low": "#3B82F6"}
SEV_ICON = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🔵"}
CLASS_COLOR = {"Unclassified": "#64748B", "True Positive": "#EF4444", "False Positive": "#10B981", "Needs Review": "#EAB308"}
CLASS_ICON = {"Unclassified": "⚪", "True Positive": "🔴", "False Positive": "🟢", "Needs Review": "🟡"}
SLA_COLOR = {"On Track": "#10B981", "At Risk": "#F59E0B", "Breached": "#EF4444", "Met": "#3B82F6"}
SLA_ICON = {"On Track": "🟢", "At Risk": "🟠", "Breached": "🔴", "Met": "✅"}
TIER_COLOR = {"P1 - Critical": "#EF4444", "P2 - High": "#F97316", "P3 - Medium": "#EAB308", "P4 - Low": "#3B82F6"}

# MITRE ATT&CK enterprise tactics in kill-chain order (used to sort charts).
KILL_CHAIN_ORDER = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
    "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
    "Collection", "Command and Control", "Exfiltration", "Impact",
]
