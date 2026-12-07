"""correlation_engine.py — detection & correlation (brief role 3: alert filtering and classification logic).

* find_alert_clusters: groups unlinked alerts sharing a host, user or IP inside a time window.
* get_entity_blast_radius: every alert connected to a host / user / IP (entity pivot).
* calculate_case_risk_score: explainable 0–100 case priority score.
* load_playbooks / lookup_playbook: offline MITRE ATT&CK knowledge base.

Implementation: core/correlation.py, core/scoring.py, core/knowledge_base.py.
"""
from core.correlation import find_alert_clusters, get_entity_blast_radius  # noqa: F401
from core.knowledge_base import load_playbooks, lookup_playbook  # noqa: F401
from core.scoring import calculate_case_risk_score  # noqa: F401
