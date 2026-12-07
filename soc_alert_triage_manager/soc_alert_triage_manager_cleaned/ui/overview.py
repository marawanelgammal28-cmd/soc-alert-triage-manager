"""SOC overview, operational metrics and suggested incident clusters."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from case_manager import get_case_alerts
from correlation_engine import calculate_case_risk_score, find_alert_clusters
from database import SLA_TARGET_MINUTES, get_alert, get_alerts_with_sla, get_cases
from triage_logic import get_sla_summary
from ui.actions import create_case_from_alerts, flash, record_audit
from ui.components import (badge, card, card_title, donut, esc, hbar, html_block, humanize, is_real, pie_with_legend,
                           section, severity_of, show_fig, stat_tile, style_fig, table, tactic_name)
from ui.settings import (ALERT_STATUSES, CLASS_COLOR, CLASSIFICATIONS, DB_PATH, KILL_CHAIN_ORDER, SEV_COLOR, SEV_ICON, SEVERITIES,
                         SLA_COLOR, SLA_STATES, TIER_COLOR)

MAX_CLUSTERS_SHOWN = 10


def render(has_alerts: bool, analyst: str, critical_assets: list[str], refresh_seconds: int | None) -> None:
    if not has_alerts:
        st.info("Import alerts to view operational analytics.")
        return
    st.fragment(run_every=refresh_seconds)(render_live_analytics)(refresh_seconds)
    render_clusters(analyst, critical_assets)


def render_live_analytics(refresh_seconds: int | None) -> None:
    alerts = get_alerts_with_sla(DB_PATH)
    if not alerts:
        return
    now = datetime.now(timezone.utc).strftime("%H:%M:%S UTC")
    html_block(f'<div class="live"><span class="dot"></span>Updated {now}</div>')
    frame = pd.DataFrame(alerts)
    frame["severity_label"] = [severity_of(a) for a in alerts]
    render_headline(alerts)
    render_verdicts(frame)
    render_over_time(frame)
    render_distributions(frame, alerts)


# --- response-time helpers ----------------------------------------------------------
def _parse(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def response_minutes(alert: dict[str, Any]) -> float | None:
    """Minutes from import to the analyst's first action on the alert (None = still waiting).
    First action = a verdict, a status change, a severity override, or linking it to a case."""
    start, first = _parse(alert.get("ingested_at")), _parse(alert.get("first_response_at"))
    if not start or not first:
        return None
    return max(0.0, (first - start).total_seconds() / 60)


def waiting_minutes(alert: dict[str, Any], now: datetime) -> float | None:
    """How long an alert has been waiting for its first action (None = already answered)."""
    start = _parse(alert.get("ingested_at"))
    if not start or alert.get("first_response_at"):
        return None
    return max(0.0, (now - start).total_seconds() / 60)


def format_minutes(minutes: float) -> str:
    if minutes < 1:
        return "< 1 min"
    if minutes < 60:
        return f"{minutes:.0f} min"
    if minutes < 48 * 60:
        return f"{int(minutes // 60)}h {int(minutes % 60):02d}m"
    return f"{minutes / 1440:.1f} days"


# --- headline metrics ------------------------------------------------------------------
ROW1, ROW2, ROW3, ROW4, ROW5 = 190, 380, 380, 380, 340


def render_headline(alerts: list[dict[str, Any]]) -> None:
    now = datetime.now(timezone.utc)
    triaged = sum((a.get("classification") or "Unclassified") != "Unclassified" for a in alerts)
    progress = 100 * triaged / len(alerts)
    answered = [m for a in alerts if (m := response_minutes(a)) is not None]
    waiting = [w for a in alerts if (w := waiting_minutes(a, now)) is not None]

    cases = get_cases(DB_PATH)
    case_alerts = [get_case_alerts(c["case_id"], DB_PATH) for c in cases]
    avg_alerts = sum(len(items) for items in case_alerts) / len(cases) if cases else 0.0
    avg_sources = sum(len({a.get("source") for a in items}) for items in case_alerts) / len(cases) if cases else 0.0

    col1, col2, col3, col4 = st.columns(4)
    with col1, card(ROW1):
        color = "#22C55E" if progress >= 75 else ("#EAB308" if progress >= 25 else "#E5E7EB")
        stat_tile("Triage progress", f"{progress:.0f}%", f"{triaged} of {len(alerts)} alerts classified", color)
    with col2, card(ROW1):
        if answered:
            mean = sum(answered) / len(answered)
            in_sla = 100 * sum(response_minutes(a) is not None and response_minutes(a) <= SLA_TARGET_MINUTES[severity_of(a)]
                               for a in alerts) / len(answered)
            color = "#22C55E" if in_sla >= 90 else ("#EAB308" if in_sla >= 70 else "#EF4444")
            stat_tile("Mean time to first response", format_minutes(mean), f"{len(answered)} acted on · {len(waiting)} waiting · {in_sla:.0f}% within SLA", color)
        else:
            stat_tile("Mean time to first response", "—", f"{len(waiting)} waiting · no responses recorded", "#6B7280")
    with col3, card(ROW1):
        stat_tile("Average alerts per case", f"{avg_alerts:.1f}" if cases else "—", f"Across {len(cases)} case(s)", "#22D3EE")
    with col4, card(ROW1):
        stat_tile("Average sensors per case", f"{avg_sources:.1f}" if cases else "—", f"Across {len(cases)} case(s)", "#A78BFA")


def render_verdicts(frame: pd.DataFrame) -> None:
    with card(ROW2):
        card_title("Verdict breakdown")
        counts = frame["classification"].fillna("Unclassified").value_counts()
        pie_with_legend(
            CLASSIFICATIONS,
            [int(counts.get(value, 0)) for value in CLASSIFICATIONS],
            [CLASS_COLOR[value] for value in CLASSIFICATIONS],
            320,
        )
# --- row 3: alerts over time ------------------------------------------------------------
def render_over_time(frame: pd.DataFrame) -> None:
    valid = frame[frame["timestamp_valid"].fillna(0).astype(int) == 1].copy()
    with card(ROW3):
        card_title("Alerts over time (per hour, UTC) · totals by severity in the legend")
        if valid.empty:
            st.caption("No timestamp-verified alerts to plot.")
            return
        valid["hour"] = pd.to_datetime(valid["timestamp"], utc=True, errors="coerce").dt.floor("h")
        counts = valid.groupby(["hour", "severity_label"]).size().unstack(fill_value=0)
        fig = go.Figure()
        for severity in reversed(SEVERITIES):  # Low at the bottom, Critical on top
            if severity in counts.columns:
                # Legend shows the total per severity (brief: "dashboard totals by severity and status").
                fig.add_bar(x=counts.index, y=counts[severity], name=f"{severity} ({int(counts[severity].sum())})", marker=dict(color=SEV_COLOR[severity]),
                            hovertemplate=f"%{{x|%d %b %H:00}} · {severity}: %{{y}}<extra></extra>")
        style_fig(fig, 270)
        fig.update_layout(barmode="stack", bargap=0.25, margin=dict(l=8, r=8, t=28, b=8),
                          legend=dict(orientation="h", yanchor="bottom", y=1.0, xanchor="right", x=1.0))
        fig.update_yaxes(range=[0, int(counts.sum(axis=1).max()) * 1.15 + 1])
        show_fig(fig)


# --- rows 4-5: distributions --------------------------------------------------------------
def render_distributions(frame: pd.DataFrame, alerts: list[dict[str, Any]]) -> None:
    col1, col2, col3 = st.columns([1.3, 1, 1])
    with col1, card(ROW4):
        card_title("MITRE ATT&CK tactic coverage")
        tactics = frame["mitre_tactic"].map(tactic_name).value_counts()
        ordered = sorted(tactics.index, key=lambda t: KILL_CHAIN_ORDER.index(t) if t in KILL_CHAIN_ORDER else 99)
        hbar(ordered, [int(tactics[t]) for t in ordered], "#6366F1", height=300)
    with col2, card(ROW4):
        card_title("SLA response status")
        sla = get_sla_summary(alerts)
        donut(SLA_STATES, [sla[s] for s in SLA_STATES], [SLA_COLOR[s] for s in SLA_STATES], "first response")
    with col3, card(ROW4):
        card_title("Alerts by investigation status")
        statuses = frame["status"].fillna("New").value_counts()
        order = [s for s in ALERT_STATUSES if s in statuses.index] + [s for s in statuses.index if s not in ALERT_STATUSES]
        hbar(order, [int(statuses[s]) for s in order], "#22D3EE", height=300)

    col4, col5 = st.columns(2)
    with col4, card(ROW5):
        card_title("Most targeted hosts")
        hosts = frame[frame["host"].map(is_real)]["host"].value_counts().head(8)
        hbar(list(hosts.index), [int(v) for v in hosts.values], "#0EA5E9", height=270)
    with col5, card(ROW5):
        card_title("Most active user accounts")
        users = frame[frame["username"].map(is_real)]["username"].value_counts().head(8)
        hbar(list(users.index), [int(v) for v in users.values], "#A78BFA", height=270)


# --- smart correlation (SF-1) -------------------------------------------------------
def merge_clusters(raw_clusters: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The engine returns one cluster per shared entity. When host, user and IP all point to
    the same alerts, show a single suggestion that lists every shared entity."""
    merged: dict[frozenset[str], dict[str, Any]] = {}
    for cluster in raw_clusters:
        group = merged.setdefault(frozenset(cluster["alert_ids"]), {**cluster, "pivots": []})
        group["pivots"].append((str(cluster["pivot_type"]), str(cluster["pivot_value"])))

    severity_rank = {s: i for i, s in enumerate(SEVERITIES)}
    clusters = list(merged.values())
    for cluster in clusters:
        minutes = re.search(r"within (\d+) minute", str(cluster.get("correlation_reason") or ""))
        shared = ", ".join(f"{kind} {value}" for kind, value in cluster["pivots"])
        cluster["why"] = f"{cluster['alert_count']} unlinked alerts share {shared}" + (f" within {minutes.group(1)} minutes" if minutes else "")
    return sorted(clusters, key=lambda c: (severity_rank.get(str(c.get("highest_severity")).title(), 9), -int(c["alert_count"])))


def drop_overlaps(clusters: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sliding time windows produce many near-identical clusters for one attack. Keep a cluster
    only if at least half of its alerts are not already in a higher-ranked cluster."""
    kept: list[dict[str, Any]] = []
    covered: set[str] = set()
    for cluster in clusters:  # already sorted: most severe and largest first
        ids = set(cluster["alert_ids"])
        if len(ids - covered) * 2 >= len(ids):
            kept.append(cluster)
            covered |= ids
    return kept


def render_clusters(analyst: str, critical_assets: list[str]) -> None:
    section("Suggested incident clusters")
    left, right = st.columns([2, 3])
    window = left.slider("Correlation time window (minutes)", min_value=5, max_value=180, value=60, step=5,
                         help="Every alert in a cluster must fall within this window.")
    raw_clusters = find_alert_clusters(time_window_minutes=window, min_alerts=2, db_path=DB_PATH)
    clusters = drop_overlaps(merge_clusters(raw_clusters))
    right.markdown(f'<div class="muted" style="padding-top:1.9rem">{len(clusters)} suggested cluster(s) · '
                   'only unlinked alerts with verified timestamps are considered</div>', unsafe_allow_html=True)
    if not clusters:
        st.info("No clusters for this window. Widen the window, or the related alerts may already be linked to cases.")
    show_all = len(clusters) > MAX_CLUSTERS_SHOWN and st.toggle(f"Show all {len(clusters)} clusters (default: top {MAX_CLUSTERS_SHOWN})")
    for cluster in clusters if show_all else clusters[:MAX_CLUSTERS_SHOWN]:
        render_cluster_card(cluster, analyst, critical_assets)


def render_cluster_card(cluster: dict[str, Any], analyst: str, critical_assets: list[str]) -> None:
    severity = str(cluster.get("highest_severity") or "Medium").title()
    alerts = sorted((a for a in (get_alert(i, DB_PATH) for i in cluster["alert_ids"]) if a), key=lambda a: str(a.get("timestamp")))
    projected = calculate_case_risk_score(alerts, critical_assets=critical_assets)
    tier = projected["priority_tier"]
    score_badge = badge(f"Projected score {projected['risk_score']}/100 · {tier}", TIER_COLOR[tier])
    entities ="".join(f'<span style="font-weight:700">{esc(kind)}: <span class="case-id">{esc(value)}</span></span>'
                       for kind, value in cluster["pivots"])

    with st.container(border=True):
        info, action = st.columns([4, 1.2])
        with info:
            html_block(
                f'<div style="display:flex;gap:.5rem;align-items:center;flex-wrap:wrap">{badge(severity, SEV_COLOR.get(severity, "#64748B"), solid=True)}{entities}</div>'
                f'<div class="muted" style="margin-top:.3rem">{cluster["alert_count"]} alerts · {esc(cluster["start_time"])} → {esc(cluster["end_time"])}</div>'
                f'<div class="muted" style="margin-top:.35rem">💡 <b>Why grouped:</b> {esc(cluster["why"])}.</div>'
                f'<div style="margin-top:.4rem">{score_badge}</div>'
            )
        with action:
            if st.button("Promote to case", icon=":material/add_circle:", key=f"promote_{cluster['cluster_id']}", type="primary", width="stretch",
                         help="Creates an incident case with these alerts linked."):
                title = "Correlated activity — " + " / ".join(f"{kind} {value}" for kind, value in cluster["pivots"][:2])
                case_id = create_case_from_alerts(title, analyst, "Open",
                                                  "Validate the shared entity, review the linked alert sequence, and confirm scope.",
                                                  cluster["alert_ids"], analyst, critical_assets)
                record_audit(analyst, "PROMOTE_CORRELATION_CLUSTER", case_id,
                             {"cluster_id": cluster["cluster_id"], "alert_ids": cluster["alert_ids"], "reason": cluster["why"]})
                st.session_state["case_pick"] = case_id
                flash(f"Incident case {case_id} created with {len(cluster['alert_ids'])} linked alerts. "
                      "Open the Incident Case Manager tab to investigate.")
                st.rerun()

        with st.expander(f"View {len(alerts)} alerts in this cluster"):
            sequence = '<span class="kc-arrow">→</span>'.join(
                f'<span class="chip">{esc(str(a.get("timestamp"))[11:16])} · {esc(humanize(a.get("event_type")))}</span>' for a in alerts)
            html_block(f'<div class="killchain">{sequence}</div>')
            table([{
                "Alert": a["alert_id"], "Time (UTC)": a.get("timestamp"), "Event": humanize(a.get("event_type")),
                "Severity": f"{SEV_ICON[severity_of(a)]} {severity_of(a)}", "MITRE tactic": tactic_name(a.get("mitre_tactic")),
                "Host": a.get("host"), "User": a.get("username"), "Source IP": a.get("source_ip"), "Sensor": a.get("source"),
            } for a in alerts])
