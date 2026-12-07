"""triage_logic.py — alert filtering and SLA logic (brief role 3: alert filtering and classification logic).

Brief, Project 1 roadmap step 5: "Write and test separate functions for filtering by
date, severity, host, user and classification." Each filter below is one small,
separately tested function. filter_alerts() combines every filter at once (logical AND)
for the Alert Triage screen.

SLA targets: Critical 15 min · High 1 h · Medium 4 h · Low 24 h (evaluate_sla).
Implementation details: core/filters.py and core/database.py.
"""
from __future__ import annotations

from datetime import date, datetime
from typing import Any, Iterable, Mapping

from core.database import calculate_sla_metrics, get_sla_summary  # noqa: F401
from core.filters import filter_alert_records

Alerts = Iterable[Mapping[str, Any]]


def _same(value: Any, wanted: str) -> bool:
    return str(value or "").strip().casefold() == str(wanted).strip().casefold()


def filter_by_date(alerts: Alerts, date_from: date | str | None, date_to: date | str | None) -> list[dict[str, Any]]:
    """Alerts whose valid timestamp falls between date_from and date_to (inclusive).
    Alerts with a missing or invalid timestamp are excluded, because their date is unknown."""
    return filter_alert_records(alerts, date_from=date_from, date_to=date_to)


def filter_by_severity(alerts: Alerts, severity: str) -> list[dict[str, Any]]:
    """Alerts with this analyst severity (Low / Medium / High / Critical)."""
    return [dict(a) for a in alerts if _same(a.get("current_severity") or a.get("severity_hint"), severity)]


def filter_by_host(alerts: Alerts, host: str) -> list[dict[str, Any]]:
    """Alerts raised on this host (case-insensitive)."""
    return [dict(a) for a in alerts if _same(a.get("host"), host)]


def filter_by_user(alerts: Alerts, username: str) -> list[dict[str, Any]]:
    """Alerts involving this user account (case-insensitive)."""
    return [dict(a) for a in alerts if _same(a.get("username"), username)]


def filter_by_classification(alerts: Alerts, classification: str) -> list[dict[str, Any]]:
    """Alerts with this verdict: Unclassified, True Positive, False Positive or Needs Review."""
    return [dict(a) for a in alerts if _same(a.get("classification") or "Unclassified", classification)]


def filter_alerts(
    alerts: Alerts, *,
    date_from: date | datetime | str | None = None,
    date_to: date | datetime | str | None = None,
    severity: str | None = None,
    host: str | None = None,
    username: str | None = None,
    source_ip: str | None = None,
    classification: str | None = None,
    status: str | None = None,
    keyword: str = "",
) -> list[dict[str, Any]]:
    """Return the alerts that match every filter that is set (None / "All" = ignored).
    Used by the Alert Triage screen; all filters combine (logical AND)."""
    return filter_alert_records(
        alerts, date_from=date_from, date_to=date_to, severity=severity, host=host,
        username=username, source_ip=source_ip, classification=classification,
        status=status, search_text=keyword,
    )


def evaluate_sla(alert: Mapping[str, Any], now: datetime | None = None) -> dict[str, Any]:
    """SLA target, due time, remaining minutes and status for one alert."""
    return calculate_sla_metrics(alert, now=now)
