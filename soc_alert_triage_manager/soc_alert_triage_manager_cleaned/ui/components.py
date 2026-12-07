"""Small reusable building blocks: text helpers, badges, cards and charts."""
from __future__ import annotations

import html
import re
from pathlib import Path
from typing import Any

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from ui.settings import SEVERITIES

PLACEHOLDERS = {"", "n/a", "unknown", "none"}
ACRONYMS = {"Smb": "SMB", "Rdp": "RDP", "Vpn": "VPN", "Dns": "DNS", "Powershell": "PowerShell", "Cmd": "CMD", "Ip": "IP"}


# --- text helpers ------------------------------------------------------------
def esc(value: Any) -> str:
    """HTML-escape any value before putting it inside custom HTML."""
    return html.escape("" if value is None else str(value), quote=True)


def is_real(value: Any) -> bool:
    """False for placeholders such as 'N/A' or 'Unknown'."""
    return str(value or "").strip().casefold() not in PLACEHOLDERS


def humanize(event_type: Any) -> str:
    """'lateral_movement_smb' -> 'Lateral Movement SMB'."""
    words = str(event_type or "Unknown event").replace("_", " ").title().split()
    return " ".join(ACRONYMS.get(word, word) for word in words)


def tactic_name(tactic: Any) -> str:
    """'Execution (TA0002)' -> 'Execution'."""
    return re.sub(r"\s*\(TA\d+\)\s*$", "", str(tactic or "")).strip() or "Unmapped"


def technique_id(technique: Any) -> str:
    """'... PowerShell (T1059.001)' -> 'T1059.001'."""
    match = re.search(r"\((T\d{4}(?:\.\d{3})?)\)", str(technique or ""))
    return match.group(1) if match else ""


def fmt_time(value: Any) -> str:
    """'2026-12-07T18:49:16Z' -> '07 Dec 2026, 18:49 UTC' (unparseable values are returned unchanged)."""
    from datetime import datetime
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).strftime("%d %b %Y, %H:%M UTC")
    except (TypeError, ValueError):
        return str(value or "—")


def card(height: int) -> Any:
    """A bordered card with a fixed height, so every card in a row lines up."""
    return st.container(border=True, height=height)


def severity_of(alert: dict[str, Any]) -> str:
    value = str(alert.get("current_severity") or alert.get("severity_hint") or "Medium").title()
    return value if value in SEVERITIES else "Medium"


# --- HTML building blocks ------------------------------------------------------
def load_css() -> None:
    css = (Path(__file__).with_name("style.css")).read_text(encoding="utf-8")
    st.markdown(f"<style>{css}</style>", unsafe_allow_html=True)


def html_block(markup: str) -> None:
    st.markdown(markup, unsafe_allow_html=True)


def badge(text: str, color: str, *, solid: bool = False) -> str:
    if solid:
        return f'<span class="badge" style="background:{color};color:#fff;border-color:{color}">{esc(text)}</span>'
    return f'<span class="badge" style="color:{color};border-color:{color}55;background:{color}1A">{esc(text)}</span>'


def section(title: str, caption: str = "") -> None:
    sub = f'<div class="section-sub">{esc(caption)}</div>' if caption else ""
    html_block(f'<div class="section-head"><div class="section-title">{esc(title)}</div>{sub}</div>')


def card_title(text: str) -> None:
    html_block(f'<div class="card-title">{esc(text)}</div>')


def kpi(label: str, value: Any, sub: str, color: str) -> str:
    return (f'<div class="kpi" style="--k:{color}"><div class="kpi-label">{esc(label)}</div>'
            f'<div class="kpi-value">{esc(value)}</div><div class="kpi-sub">{esc(sub)}</div></div>')


def note_card(note: dict[str, Any]) -> None:
    note_type = str(note.get("note_type") or "Triage_Finding").replace("_", " ")
    html_block(f'<div class="tl-item tl-note" style="margin-bottom:.5rem"><div class="tl-time">{esc(note.get("created_at"))} · '
               f'{esc(note.get("analyst_name"))} · {esc(note_type)}</div>'
               f'<div class="tl-meta" style="color:#E6EDF7">{esc(note.get("note_text"))}</div></div>')


# --- charts (Plotly renders locally, no network calls) ---------------------------
CHART_CONFIG = {"displayModeBar": False, "responsive": True}


def style_fig(fig: go.Figure, height: int = 300) -> go.Figure:
    """Apply the dark theme to any Plotly figure."""
    fig.update_layout(
        height=height, margin=dict(l=8, r=8, t=8, b=8),
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font=dict(color="#D4D4D4", size=12),
        legend=dict(orientation="h", yanchor="bottom", y=-0.25, xanchor="center", x=0.5, bgcolor="rgba(0,0,0,0)"),
        hoverlabel=dict(bgcolor="#1F1F1F", bordercolor="#3A3A3A", font=dict(color="#E6EDF7")),
    )
    fig.update_xaxes(gridcolor="rgba(148,163,184,.10)", zerolinecolor="rgba(148,163,184,.15)")
    fig.update_yaxes(gridcolor="rgba(148,163,184,.10)", zerolinecolor="rgba(148,163,184,.15)")
    return fig


def show_fig(fig: go.Figure) -> None:
    st.plotly_chart(fig, width="stretch", config=CHART_CONFIG)


def donut(labels: list[str], values: list[int], colors: list[str], center: str) -> None:
    fig = go.Figure(go.Pie(
        labels=labels, values=values, hole=0.66, sort=False,
        marker=dict(colors=colors, line=dict(color="#161616", width=2)),
        text=[str(v) if v else "" for v in values], textinfo="text",
        hovertemplate="%{label}: %{value}<extra></extra>",
    ))
    fig.add_annotation(text=center, showarrow=False, font=dict(size=13, color="#94A3B8"))
    show_fig(style_fig(fig, 280))


def hbar(labels: list[str], values: list[int], color: str, height: int = 300) -> None:
    if not values:
        st.caption("No data yet.")
        return
    fig = go.Figure(go.Bar(x=values, y=labels, orientation="h", marker=dict(color=color), text=values,
                           textposition="outside", cliponaxis=False, hovertemplate="%{y}: %{x}<extra></extra>"))
    fig.update_yaxes(autorange="reversed", automargin=True)
    fig.update_xaxes(range=[0, max(values) * 1.2 + 1])  # space for the number at the end of the longest bar
    style_fig(fig, height)
    fig.update_layout(margin=dict(l=8, r=24, t=8, b=8))
    show_fig(fig)


def table(rows: list[dict[str, Any]], **kwargs: Any) -> Any:
    """Show a list of dicts as a full-width table without the index column."""
    return st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True, **kwargs)


# --- overview widgets (big-number tile and pie with legend) ---------------------------
def stat_tile(title: str, value: str, caption: str, color: str, hint: str = "") -> None:
    """One large number with a caption, like a wall-board KPI. Place it inside card()."""
    tip = f'<div class="stat-hint">ⓘ {esc(hint)}</div>' if hint else ""
    html_block(f'<div class="stat"><div class="stat-title">{esc(title)}</div>'
               f'<div class="stat-value" style="color:{color}">{esc(value)}</div>'
               f'<div class="stat-caption">{esc(caption)}</div>{tip}</div>')


def pie_with_legend(labels: list[str], values: list[int], colors: list[str], height: int = 300) -> None:
    """Pie chart whose legend shows each slice's percentage."""
    total = sum(values) or 1
    keep = [(l, v, c) for l, v, c in zip(labels, values, colors) if v]
    if not keep:
        st.caption("No data yet.")
        return
    fig = go.Figure(go.Pie(
        labels=[f"{l} ({100 * v / total:.1f}%)" for l, v, _ in keep], values=[v for _, v, _ in keep],
        marker=dict(colors=[c for _, _, c in keep], line=dict(color="#1F1F1F", width=2)),
        sort=False, textinfo="none", hovertemplate="%{label}: %{value} alerts<extra></extra>",
    ))
    style_fig(fig, height)
    fig.update_layout(legend=dict(orientation="v", yanchor="middle", y=0.5, xanchor="left", x=1.02, font=dict(size=12)),
                      margin=dict(l=4, r=4, t=4, b=4))
    show_fig(fig)
