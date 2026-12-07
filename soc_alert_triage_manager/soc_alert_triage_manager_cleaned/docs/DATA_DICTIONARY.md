# Data dictionary

Brief, Project 1 section J requires a "synthetic dataset and data dictionary". All data is synthetic
(fictional users and hosts, RFC 5737 / RFC 1918 IP addresses).

## 1. Input alert file (CSV or JSON)

| Field | Required | Type | Example | Validation / normalisation |
|---|---|---|---|---|
| `alert_id` | Yes | text, unique | `ALT-1001` | File rejected if the column is missing. Duplicate IDs are skipped so analyst work is never overwritten. |
| `timestamp` | Yes | ISO-8601 text | `2026-12-07T08:00:00Z` | Converted to UTC `YYYY-MM-DDTHH:MM:SSZ`. Blank/unparseable values are kept, flagged `timestamp_valid = 0` and isolated in timelines. |
| `source` | Yes | text | `EDR` | Sensor name: Firewall, EDR, Windows_Security, VPN_Gateway, IDS, Email_Gateway. |
| `event_type` | Yes | text | `PowerShell_Encoded_Cmd` | Matched (case-insensitive, with aliases) to `knowledge_base/mitre_playbooks.json`; unknown types show "Unmapped". |
| `description` | Yes | text | `Encoded PowerShell launched…` | Shown in the inspector, timeline and reports. |
| `severity_hint` | Yes | Low / Medium / High / Critical | `High` | Title-cased; sets the SLA target (15 min / 1 h / 4 h / 24 h). |
| `username` | No | text | `a.hassan` | Trimmed; blank → `Unknown`. |
| `host` | No | text | `FIN-LAPTOP-12` | Trimmed and upper-cased; blank → `UNKNOWN`. |
| `source_ip` | No | IPv4/IPv6 | `198.51.100.41` | Syntax-checked; invalid values kept and flagged; blank → `N/A`. |

The original row is always preserved unchanged as `raw_record_json` with its SHA-256 hash.

## 2. Stored fields added by the application (`alerts` table)

| Field | Meaning |
|---|---|
| `timestamp_raw` / `timestamp_norm` / `timestamp_valid` | Original value, normalised UTC value, 1 = valid / 0 = missing or invalid |
| `analyst_severity` | Severity after analyst review (starts as `severity_hint`) |
| `classification` | Unclassified, True Positive, False Positive, Needs Review |
| `status` | New, In Progress, Escalated, Closed |
| `mitre_tactic` / `mitre_technique` | From the local MITRE ATT&CK knowledge base |
| `raw_record_json` / `raw_hash_sha256` | Original record and its SHA-256 fingerprint |
| `ingested_at` / `updated_at` | When the record was imported / last changed |
| `sla_due_at` / `first_response_at` | SLA deadline and the time of the first analyst action |

## 3. Other tables

| Table | Key fields |
|---|---|
| `cases` | `case_id` (INC-YYYY-NNN), `title`, `owner`, `status`, `priority_score`, `priority_tier`, `risk_breakdown`, `next_review_action`, `created_at`, `updated_at` |
| `case_alerts` | `case_id`, `alert_id`, `linked_by`, `linked_at` — unique pair |
| `notes` | `alert_id` or `case_id`, `author`, `note_type` (Triage_Finding / Escalation / Containment_Advice), `note_text`, `created_at` |
| `audit_log` | `timestamp`, `analyst_name`, `entity_type`, `entity_id`, `action`, `old_value`, `new_value`, `previous_hash`, `entry_hash` — append-only, SHA-256 hash-chained |

## 4. Bundled datasets

| File | Records | Purpose |
|---|---|---|
| `data/synthetic_alerts.csv` / `.json` | 36 | Fixed reference dataset (test cases TC-01…TC-07 and demo) |
| Generated in the app (🎲 button) | 30–37 | New random dataset on every click, same columns |
| `tests/fixtures/tc01_valid_30_alerts.csv` / `.json` | 30 | Exact-count import test |
| `data/malformed_alerts_demo.csv` | 2 | Missing `source` and `severity_hint` — validation test |
