"""Offline MITRE ATT&CK knowledge-base loader shared by every module.

Playbook keys and their optional ``aliases`` are matched case-insensitively,
so both the bundled snake_case event types (``suspicious_powershell``) and the
brief's signature style (``PowerShell_Encoded_Cmd``) resolve to one playbook.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PLAYBOOK_PATH = PROJECT_ROOT / "knowledge_base" / "mitre_playbooks.json"


def normalize_event_type(value: Any) -> str:
    return "" if value is None else str(value).strip().casefold().replace(" ", "_").replace("-", "_")


def expand_playbooks(payload: Any) -> dict[str, dict[str, Any]]:
    """Return a lookup keyed by normalised event type and every alias."""
    if not isinstance(payload, Mapping):
        return {}
    lookup: dict[str, dict[str, Any]] = {}
    for key, item in payload.items():
        if not isinstance(item, Mapping):
            continue
        entry = dict(item)
        entry.setdefault("event_type", str(key))
        lookup[normalize_event_type(key)] = entry
    for key, item in payload.items():
        if not isinstance(item, Mapping):
            continue
        for alias in item.get("aliases") or []:
            lookup.setdefault(normalize_event_type(alias), lookup[normalize_event_type(key)])
    return lookup


def load_playbooks(path: str | Path | None = None) -> dict[str, dict[str, Any]]:
    source = Path(path) if path else PLAYBOOK_PATH
    try:
        payload = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}
    return expand_playbooks(payload)


def lookup_playbook(playbooks: Mapping[str, Mapping[str, Any]], event_type: Any) -> dict[str, Any]:
    found = playbooks.get(normalize_event_type(event_type)) if playbooks else None
    return dict(found) if found else {}
