# SOC Alert Triage & Incident Case Manager


A local, offline SOC analyst workstation built with **Python, Streamlit, Pandas, Plotly, and SQLite**. This project is aligned to the University of East London / European Universities in Egypt CyberOps Project 1 requirements supplied with the assignment.

The application is a coursework and demonstration platform using synthetic security alerts only. It is not a production SIEM, does not connect to real security appliances, and does not perform host isolation, firewall blocking, or other automated containment.

## 1. Compliance and operating boundaries

- **Offline application:** application code makes no external API, threat-intelligence, SIEM, EDR, firewall, or other network requests.
- **Synthetic information only:** bundled records use fictional users/hosts and documentation/private IP ranges. No real company or personal data is bundled.
- **Human-in-the-loop:** recommendations and playbooks are guidance for analyst review. The application does not execute containment actions.
- **Local persistence:** case, alert, note, and audit data are held in `soc_triage.db` beside `app.py`.
- **Evidence integrity:** original parsed alert rows are preserved as JSON and fingerprinted with SHA-256. The audit log is append-only through SQLite triggers and protected by a verifiable hash chain. This is tamper-evident local logging, not a guarantee against an administrator who can directly replace the database file or application.
- **Privacy-friendly Streamlit configuration:** anonymous usage-statistics collection is disabled in `.streamlit/config.toml`.

Installing Python packages may require an approved package repository or approved offline wheel bundle. The running application itself does not access the network. Follow your institution's device policy; do not disable or bypass application-control restrictions.

## 2. Project structure

The five module names from the brief sit at the top level, so each team member owns one clear file. Each of them is a short, documented list of the functions it provides; the longer implementation lives in `core/`, and the screens live in `ui/` (one file per tab).

```text
soc_alert_triage_manager/
├── app.py                     # Main dashboard: sidebar, header, the four tabs (≈70 lines)
├── ingestion.py               # Member 2 — CSV/JSON validation, UTC timestamps, SHA-256, MITRE tagging
├── database.py                # Member 1 — SQLite tables and hash-chained audit log
├── correlation_engine.py      # Member 3 — clustering, entity pivot, risk score, MITRE playbooks
├── triage_logic.py            # Member 4 — alert filters and SLA timers
├── case_manager.py            # Member 4 — cases, timeline, report exports
├── ui/                        # The screens
│   ├── settings.py            #   paths, option lists, colours
│   ├── components.py          #   badges, cards, charts, text helpers
│   ├── style.css              #   dark SOC theme (no web fonts — fully offline)
│   ├── actions.py             #   shared actions: create case, load data, refresh scores
│   ├── sidebar.py             #   analyst and data intake
│   ├── header.py              #   title bar, KPI command bar, welcome panel
│   ├── overview.py            #   Tab 1 — Overview & smart correlation
│   ├── triage.py              #   Tab 2 — Alert triage & entity inspector
│   ├── cases.py               #   Tab 3 — Case manager, timeline, reports
│   └── audit.py               #   Tab 4 — Audit log & data health
├── core/                      # Implementation
│   ├── database.py            #   five-table SQLite model, audit hash chain, SLA
│   ├── ingestion.py           #   parsing, validation, normalisation, hashing
│   ├── correlation.py         #   time-window clustering, blast radius
│   ├── scoring.py             #   deterministic 0–100 case score
│   ├── filters.py             #   combinable alert filters
│   ├── knowledge_base.py      #   MITRE playbook loader (with name aliases)
│   ├── scenario_generator.py  #   new random synthetic dataset on every call
│   └── reporting.py           #   timeline, Markdown/HTML/JSON dossier, executive brief
├── knowledge_base/
│   └── mitre_playbooks.json   # Ten offline event-type playbooks
├── data/
│   ├── synthetic_alerts.csv   # 36-record demo dataset (same records in .json)
│   ├── synthetic_alerts.json
│   ├── malformed_alerts_demo.csv  # Missing columns on purpose — TC-02 demo
│   └── generate_sample_data.py
├── docs/
│   ├── user_guide.html            # editable source of the guide
│   └── images/                    # screenshots used in the guide
├── tests/
│   ├── test_suite.py          # Member 5 — TC-01 … TC-07 plus regression tests
│   └── fixtures/              # Exact 30-record TC-01 files
├── .streamlit/config.toml     # Dark theme, usage statistics off
├── requirements.txt
├── install_dependencies.bat / run_app.bat
├── COMPLIANCE_MATRIX.md       # Requirement → implementation → test mapping
└── START_HERE.txt
```

**How a request flows:** `app.py` draws the page → each `ui/` tab calls the five brief modules (for example `triage.py` calls `triage_logic.filter_alerts`) → those call `core/`, which reads and writes `soc_triage.db`. Every insert or update writes one entry, with old and new values, to the hash-chained `audit_log`.

The local SQLite database file is included with the project and is initialized or migrated on startup as needed.

## 3. Requirements

- Python 3.10 or newer
- Streamlit 1.68 or newer
- Pandas 2.0 or newer
- Plotly 5.18 or newer
- pytest 8.0 or newer (for the test command; `unittest` is part of Python)

Dependencies are listed in `requirements.txt`.

## 4. Clean installation and run

Extract the ZIP into a new directory. Open PowerShell in the directory containing `app.py`.

### Windows PowerShell

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

The included `install_dependencies.bat` and `run_app.bat` provide convenience alternatives.

### macOS / Linux

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m streamlit run app.py
```

Streamlit displays a local URL in the terminal. The app listens locally; no external service is required. Plotly is used for the interactive charts and is declared as a project dependency.

## 5. Streamlit workspaces

The interface is a dark, SOC-console style workbench built for fast reading: a persistent header shows offline mode, synthetic-data status, audit-chain integrity and the active analyst, and a **KPI command bar** (total alerts, triage queue, true positives, open cases, P1 cases, SLA breaches) stays visible above every workspace. Severity, verdict, SLA and priority use one consistent colour language everywhere (Critical red, High orange, Medium amber, Low blue). On first launch a compact welcome panel points to the sidebar data-intake controls.

The university PDF specifies four dedicated workspaces; the application uses these four tabs.

### Tab 1 — SOC Executive Overview & KPIs

- Headline metrics for triage progress, mean time to first response, and average case size.
- Verdict breakdown, alert volume over time by severity, MITRE ATT&CK tactic coverage, SLA response status, and investigation status.
- Most targeted hosts and user accounts.
- **Suggested incident clusters (SF-1):** a configurable time window (default 60 min). Clusters with identical alert sets are merged so one suggestion lists every shared entity (host, user, IP). Each card shows *why* the alerts were grouped, the time span, the projected case score/priority and the event sequence, with a one-click **Promote to case** button.

### Tab 2 — Alert Triage & Entity Inspector

- Filter panel with keyword search and independent, combinable filters for host, username, source IP, severity, classification, status and UTC date range, plus a *Clear filters* button. Live counters show matching, high/critical, unclassified and SLA-breached alerts.
- Alert queue with colour-coded severity, verdict and SLA columns. Clicking a row opens it in the inspector.
- Alert inspector header card: event, sensor, severity/verdict/status badges, description and SLA countdown. Four sub-tabs:
  - **Entities & pivot (SF-4):** one-click Host / User / IP buttons show the blast radius (related alerts, hosts and accounts across the dataset).
  - **MITRE & playbook (SF-2):** tactic and technique cards, the 3-step false-positive verification checklist with progress, and advisory containment steps.
  - **Triage decision:** verdict, analyst severity and workflow status, plus timestamped notes typed as `Triage_Finding`, `Escalation` or `Containment_Advice`.
  - **Evidence & notes:** SHA-256 fingerprint, original vs normalised timestamp, the unchanged raw record and the note history.

### Tab 3 — Incident Case Manager & Attack Timeline

- Case register sorted by risk (score progress bar, priority tier, status, owner) and a manual case-creation form.
- Case header with ID, title, priority tier, status, owner and next review action.
- **Case priority gauge** and a **waterfall chart** that shows every point of the SF-3 formula (base severity, extra alerts, multi-source diversity, true-positive verification, critical asset), with the exact formula text used in reports.
- **Attack timeline:** MITRE kill-chain progression strip, then a visual chronological timeline of alerts and analyst notes. Records with missing or unverified timestamps are isolated in a highlighted data-gap section and never given a guessed order.
- Linked evidence table (with SHA-256 and CSV export), case notes, case management (status, owner, next action, link/unlink alerts with automatic score recalculation) and **Reports**: Executive Incident Brief (previewed in-app), Technical Dossier in HTML, Markdown and JSON.

### Tab 4 — Audit Log & Data Health

- Audit-chain integrity banner (verified / failed with the failing log ID).
- Data-health metrics (clean-record percentage, invalid timestamps, blank optional fields, malformed IPs) and the affected records.
- Searchable audit trail with action filter: analyst, action, entity, old value, new value, timestamp and entry hash.

### Sidebar controls

- **Active analyst name:** attributed to every decision, note, link and export in the audit trail.
- **Generate sample alerts:** creates a new synthetic dataset (30–37 alerts); the generated CSV can be downloaded.
- **Upload alert files:** imports one or more local CSV/JSON files.
- **Automatic refresh:** KPI and Overview analytics refresh every 30 seconds.

The default critical-asset list is applied internally to case-risk scoring. Demo scripts, database reset controls, and technical scoring notes are not shown in the analyst interface.

## 6. Data model and normalisation

The canonical SQLite model contains the five tables specified in the PDF:

1. `alerts`
2. `cases`
3. `case_alerts`
4. `notes`
5. `audit_log`

`case_alerts` is the authoritative many-to-many case/alert relationship with a unique `(case_id, alert_id)` pair, `linked_by`, and `linked_at`. A small number of compatibility columns are retained in the `alerts`, `cases`, `notes`, and `audit_log` tables to support earlier project module interfaces and older database migration. The canonical PDF fields are present.

### Alert ingestion

The required ingestion fields are `alert_id`, `timestamp`, `source`, `event_type`, `description`, and `severity_hint`. `username`, `host`, and `source_ip` are optional.

- Valid timestamps are normalized to UTC `YYYY-MM-DDTHH:MM:SSZ`.
- Missing or malformed timestamps are retained with `timestamp_valid = 0`; their raw value is preserved and a quality warning is produced.
- Blank usernames become `Unknown`; blank hosts become `UNKNOWN`; blank source IPs become `N/A`.
- Hostnames are trimmed and uppercased for consistent correlation.
- Source IPs are validated with Python's `ipaddress` module. Invalid strings are retained for review and marked with `source_ip_valid = 0`.
- Severity is normalized to `Low`, `Medium`, `High`, or `Critical`.
- Event types map to the local MITRE ATT&CK knowledge base; unknown event types are marked `Unmapped`.
- `raw_record_json` preserves the original parsed row, and `raw_hash_sha256` is SHA-256 of that stored JSON string.
- Duplicate `alert_id` records are skipped; existing analyst decisions/evidence are not overwritten.

The data dictionary in the PDF describes username, host, and source IP as optional. This implementation therefore validates the six mandatory fields and reports optional-field quality issues instead of rejecting those rows.

## 7. Bundled synthetic scenario

`data/synthetic_alerts.csv` and `data/synthetic_alerts.json` each contain 36 synthetic alerts. The built-in sample includes:

- A coordinated **five-stage** sequence involving user `a.hassan` and host `FIN-LAPTOP-12` within 36 minutes: phishing attachment, suspicious PowerShell, privilege escalation, SMB lateral movement, and unusual outbound DNS.
- More than six benign/authorized administration or scanning examples clearly described as false positives.
- Missing and malformed timestamp rows.
- Blank optional username, host, and source IP values.
- Documentation/private-use IP addresses only (RFC 5737 / RFC 1918 ranges).

For the PDF's TC-01 test matrix, `tests/fixtures/tc01_valid_30_alerts.csv` and `.json` are exact 30-record acceptance fixtures. They are separate from the 36-record built-in demo dataset, satisfying the PDF's 30+ curated dataset requirement while allowing TC-01 to assert exactly 30 imported records.

Regenerate the data files with:

```powershell
.\.venv\Scripts\python.exe data\generate_sample_data.py
```

## 8. MITRE ATT&CK playbooks

`knowledge_base/mitre_playbooks.json` contains ten offline `event_type` mappings. Each entry provides a MITRE tactic and technique ID/name, exactly three false-positive verification checks, two containment recommendations, and `aliases`. Matching is case-insensitive and includes the aliases, so both the bundled names (for example `suspicious_powershell`) and the brief's signature style (for example `PowerShell_Encoded_Cmd` → Execution / T1059.001, `Phishing_Attachment_Exec`, `Brute_Force_RDP`, `Lateral_Movement_SMB`) map correctly. The alert inspector displays the checks and recommendations for analyst consideration. No action is executed automatically.

## 9. Correlation, risk scoring, and entity pivot

`core/correlation.py` detects unlinked, timestamp-valid alerts sharing a Host, User, or IP inside a configurable time window. Cluster records include the pivot and a plain-English explanation. `get_entity_blast_radius` returns connected alerts, cases, hosts, and users for an analyst pivot.

`core/scoring.py` provides a deterministic, human-readable 0–100 case score using:

- Highest severity: Critical 40, High 30, Medium 15, Low 5.
- Additional alerts: +5 each, capped at +20.
- At least two distinct security sources: +10.
- Any True Positive classification: +15; all False Positive classifications: −20.
- A host matching the configured critical asset list: +15.

Scores are clamped to 0–100 and mapped to P1–P4 tiers. The point breakdown is stored in the case. Link/unlink, classification/severity changes, alert deletion, and case creation trigger recalculation. The analyst's manually entered Next Review Action is preserved.

## 10. SLA response tracking

SLA targets follow the PDF:

| Severity | Initial response target |
|---|---:|
| Critical | 15 minutes |
| High | 60 minutes |
| Medium | 240 minutes |
| Low | 1,440 minutes |

The SLA evaluator calculates due time from ingestion, remaining minutes, At Risk, Breached, and First Response Met status. The first analyst triage action records a first-response timestamp. A severity override before first response recalculates its due time. SLA values are local derived metrics and do not trigger automated response actions.

## 11. Reports and audit integrity

`core/reporting.py` provides:

- `build_case_timeline(case_id)`
- `export_technical_dossier_md(case_id)`
- `export_technical_dossier_html(case_id)`
- `export_technical_dossier_json(case_id)`
- `export_executive_brief_html(case_id)`

The technical dossier includes case metadata, score and breakdown, linked alert evidence and hashes, MITRE mapping, chronological timeline, missing-timestamp warning records, analyst notes, and the case's audit history. The Executive HTML Brief is designed for A4 printing and includes the incident headline, business risk, score breakdown, affected hosts/users, attack sequence with MITRE stages, containment playbook recommendations, and next review action. It is self-contained and uses local embedded CSS.

Every report export is itself recorded as an audit event. Audit records contain analyst name, entity type/ID, action, timestamp, old/new values, and a SHA-256 previous-hash chain. SQLite triggers reject ordinary UPDATE and DELETE statements against `audit_log`; the UI also offers chain verification. This is tamper-evident logging, rather than a claim that local SQLite can resist privileged file replacement.

## 12. Automated verification

All tests use temporary SQLite files and synthetic fixtures. They do not touch the application's default `soc_triage.db`.

### Run pytest

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

### Run unittest

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The PDF acceptance scenarios are implemented as follows:

| Test | Verification |
|---|---|
| TC-01 | Import exactly 30 records from valid CSV and JSON fixtures; verify row counts, SHA-256 fingerprints, and UTC `Z` timestamps. |
| TC-02 | Import malformed CSV missing `source` and `severity_hint`; assert clear error and no alert rows persisted. |
| TC-03 | Filter for `FIN-LAPTOP-12` and `High`; assert exact matching alert IDs, then verify classification/status filters compose. |
| TC-04 | Change ALT-1004 to True Positive, override severity, add a note, reconnect to SQLite, and verify persistence plus old/new analyst-attributed audit values. |
| TC-05 | Link four alerts (including one invalid timestamp) and add two notes to `INC-2026-001`; verify chronology and missing timestamp separation. |
| TC-06 | Export the technical dossier and executive brief; compare score, breakdown, MITRE tags, notes, timeline, and next action to database state. |
| TC-07 | Correlate four unlinked `a.hassan` alerts within a 45-minute window, verify the reason, create a populated case, and verify deterministic scoring. |

Additional regression tests verify brief-style MITRE alias mapping, rejection of the bundled malformed demo file, persisted note types, five-table schema, legacy database migration, append-only/hash-chained audit integrity, timestamp/hostname/IP normalization, ten playbooks, 36-record dataset, duplicate handling, risk recalculation, SLA targets, offline module imports, and export/import audit events.

## 13. Suggested five-minute demonstration

1. Click **Generate sample alerts** in the sidebar, or upload `data/synthetic_alerts.csv`. To test validation, upload `data/malformed_alerts_demo.csv`.
2. On the Overview, open the critical `FIN-LAPTOP-12` / `a.hassan` / `198.51.100.41` cluster, show *why grouped*, and click **Promote to case**.
3. In Alert Triage, inspect an alert: MITRE tactic/technique, the false-positive checklist, and one-click Host/User/IP pivot.
4. In the case, show the score gauge and waterfall, the kill-chain strip, the visual timeline with the data-gap section, then the Audit tab's verified hash chain.
5. In Reports, generate the Executive Incident Brief, preview it on screen, and download it with the Technical Dossier.

All demonstration records are synthetic and all data remains local.
