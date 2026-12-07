"""PDF-aligned pytest/unittest verification suite for the SOC application.

Coverage includes the seven acceptance scenarios in the UEL/EUE PDF plus
schema, normalization, SLA, audit-integrity, migration, and offline checks.
All tests use temporary SQLite databases and synthetic documentation data.
"""
from __future__ import annotations

import csv
import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from case_manager import build_case_timeline, export_executive_brief_html, export_technical_dossier_html, export_technical_dossier_json, export_technical_dossier_md
from correlation_engine import find_alert_clusters
from core.database import (
    add_note, attach_alerts_to_case, calculate_sla_metrics, create_case, get_alert, get_alerts,
    get_audit_logs, get_case, get_case_alerts, get_cases, get_connection, get_notes,
    init_db, log_action, remove_alert_from_case, reset_operational_data, update_alert, verify_audit_chain,
)
from core.filters import filter_alert_records
from core.ingestion import ingest_file, ingest_records, ingest_uploaded_bytes, parse_timestamp
from core.scoring import calculate_case_risk_score
from data.generate_sample_data import FIELDS, generate_sample_data, sample_records

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
PLAYBOOKS_PATH = ROOT / "knowledge_base" / "mitre_playbooks.json"


def row(alert_id: str, *, timestamp: str = "2026-12-07T08:00:00Z", source: str = "EDR",
        username: str = "a.hassan", host: str = "FIN-LAPTOP-12", source_ip: str = "198.51.100.41",
        event_type: str = "suspicious_powershell", description: str = "synthetic test alert",
        severity_hint: str = "High") -> dict[str, str]:
    return {"alert_id": alert_id, "timestamp": timestamp, "source": source, "username": username,
            "host": host, "source_ip": source_ip, "event_type": event_type,
            "description": description, "severity_hint": severity_hint}


class ProjectTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.db_path = self.root / "soc_test.db"
        init_db(self.db_path)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def import_demo(self) -> dict:
        csv_path, json_path = generate_sample_data(self.root)
        result = ingest_file(csv_path, self.db_path, actor="Test Analyst")
        self.assertTrue(result["success"], result.get("error"))
        return result


class TC01ValidImportAndEvidenceHash(ProjectTestCase):
    def test_TC_01_valid_csv_and_json_import_exact_30_records_and_hashes(self) -> None:
        csv_fixture = Path(__file__).parent / "fixtures" / "tc01_valid_30_alerts.csv"
        json_fixture = Path(__file__).parent / "fixtures" / "tc01_valid_30_alerts.json"
        csv_db = self.root / "tc01_csv.db"
        json_db = self.root / "tc01_json.db"
        csv_result = ingest_file(csv_fixture, csv_db, actor="TC-01 Analyst")
        json_result = ingest_file(json_fixture, json_db, actor="TC-01 Analyst")
        self.assertTrue(csv_result["success"], csv_result)
        self.assertTrue(json_result["success"], json_result)
        self.assertEqual(csv_result["imported_count"], 30)
        self.assertEqual(json_result["imported_count"], 30)
        self.assertEqual(len(get_alerts(csv_db)), 30)
        self.assertEqual(len(get_alerts(json_db)), 30)
        for db in (csv_db, json_db):
            for alert in get_alerts(db):
                self.assertRegex(alert["raw_hash_sha256"], r"^[0-9a-f]{64}$")
                raw = json.dumps(json.loads(alert["raw_record_json"]), ensure_ascii=False, separators=(",", ":"))
                self.assertEqual(hashlib.sha256(raw.encode("utf-8")).hexdigest(), alert["raw_hash_sha256"])
                if alert["timestamp_valid"]:
                    self.assertRegex(alert["timestamp_norm"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


class TC02SchemaValidation(ProjectTestCase):
    def test_TC_02_missing_required_columns_names_source_and_severity_hint(self) -> None:
        csv_path = self.root / "malformed.csv"
        columns = [field for field in FIELDS if field not in {"source", "severity_hint"}]
        with csv_path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=columns)
            writer.writeheader()
            writer.writerow({"alert_id": "BAD-1", "timestamp": "2026-12-07T08:00:00Z", "event_type": "phishing_attachment", "description": "missing columns"})
        result = ingest_file(csv_path, self.db_path, actor="TC-02 Analyst")
        self.assertFalse(result["success"])
        self.assertIn("Missing required columns", result["error"])
        self.assertIn("source", result["error"])
        self.assertIn("severity_hint", result["error"])
        self.assertEqual(get_alerts(self.db_path), [])
        self.assertGreaterEqual(len(get_audit_logs(self.db_path)), 1)

    def test_empty_and_malformed_json_fail_gracefully(self) -> None:
        empty = ingest_uploaded_bytes("empty.json", b"", self.db_path)
        malformed = ingest_uploaded_bytes("bad.json", b"{not-json", self.db_path)
        self.assertFalse(empty["success"])
        self.assertFalse(malformed["success"])
        self.assertIn("empty", empty["error"].lower())
        self.assertIn("malformed", malformed["error"].lower())


class TC03Filtering(ProjectTestCase):
    def test_TC_03_host_and_severity_filters_match_pdf_and_other_filters_compose(self) -> None:
        self.import_demo()
        update_alert("ALT-1001", {"classification": "True Positive", "status": "In Progress"}, self.db_path, actor="TC-03 Analyst")
        alerts = get_alerts(self.db_path)
        # PDF TC-03: FIN-LAPTOP-12 + High returns only those exact matching records.
        high_on_host = filter_alert_records(alerts, host="FIN-LAPTOP-12", severity="High")
        self.assertEqual({item["alert_id"] for item in high_on_host}, {"ALT-1001", "ALT-1002", "ALT-1004"})
        # Classification and workflow status are independently combinable filters.
        combined = filter_alert_records(alerts, host="FIN-LAPTOP-12", severity="High", classification="True Positive", status="In Progress")
        self.assertEqual([item["alert_id"] for item in combined], ["ALT-1001"])
        only_host = filter_alert_records(alerts, host="FIN-LAPTOP-12")
        self.assertEqual(len(only_host), 6)  # Five-stage chain plus later cross-source context alert.


class TC04PersistenceAndAudit(ProjectTestCase):
    def test_TC_04_classification_severity_note_and_audit_survive_reconnection(self) -> None:
        ingest_records([row("ALT-1004")], self.db_path, actor="TC-04 Importer")
        update_alert("ALT-1004", {"classification": "True Positive", "current_severity": "Critical"}, self.db_path, actor="TC-04 Analyst")
        add_note("alert", "ALT-1004", "TC-04 Analyst", "Confirmed suspicious process lineage.", "2026-12-07T08:20:00Z", self.db_path)
        # Explicitly open a fresh SQLite connection to prove disk persistence.
        con = get_connection(self.db_path)
        try:
            saved = dict(con.execute("SELECT * FROM alerts WHERE alert_id = ?", ("ALT-1004",)).fetchone())
        finally:
            con.close()
        self.assertEqual(saved["classification"], "True Positive")
        self.assertEqual(saved["analyst_severity"], "Critical")
        notes = get_notes("alert", "ALT-1004", self.db_path)
        self.assertEqual(notes[0]["analyst_name"], "TC-04 Analyst")
        updates = [item for item in get_audit_logs(self.db_path) if item["action"] == "UPDATE_ALERT" and item["target_id"] == "ALT-1004"]
        self.assertTrue(updates)
        self.assertIn("Unclassified", updates[0]["old_value"])
        self.assertIn("True Positive", updates[0]["new_value"])
        self.assertEqual(updates[0]["actor"], "TC-04 Analyst")
        self.assertTrue(verify_audit_chain(self.db_path)["valid"])


class TC05Timeline(ProjectTestCase):
    def test_TC_05_four_alerts_two_notes_sorted_and_missing_timestamp_isolated(self) -> None:
        records = sample_records()
        selected = [records[index] for index in (0, 1, 2, 26)]  # 3 valid chain stages + missing timestamp record.
        ingest_records(selected, self.db_path, actor="TC-05 Importer")
        create_case({"case_id": "INC-2026-001", "title": "Timeline verification", "owner": "TC-05 Analyst",
                     "status": "Open", "created_at": "2026-12-07T09:00:00Z", "updated_at": "2026-12-07T09:00:00Z"},
                    [item["alert_id"] for item in selected], self.db_path, actor="TC-05 Analyst")
        add_note("case", "INC-2026-001", "TC-05 Analyst", "Case opened after initial review.", "2026-12-07T09:02:00Z", self.db_path)
        add_note("alert", "ALT-1001", "TC-05 Analyst", "Attachment headers preserved.", "2026-12-07T09:03:00Z", self.db_path)
        timeline = build_case_timeline("INC-2026-001", self.db_path)
        self.assertEqual(timeline["warning_section"]["count"], 1)
        self.assertEqual(timeline["warning_section"]["records"][0]["alert_id"], "ALT-1027")
        self.assertEqual(timeline["total_record_count"], 6)
        timestamps = [item["timestamp"] for item in timeline["timeline"]]
        parsed = [datetime.fromisoformat(item.replace("Z", "+00:00")) for item in timestamps]
        self.assertEqual(parsed, sorted(parsed))
        self.assertEqual(sum(item["record_type"] == "analyst_note" for item in timeline["timeline"]), 2)


    def test_brief_H5_case_with_three_alerts_displays_chronological_timeline(self) -> None:
        # Brief, Project 1 section H: "A case with three alerts displays a chronological timeline."
        records = sample_records()
        selected = [records[2], records[0], records[1]]  # imported out of order on purpose
        ingest_records(selected, self.db_path, actor="Timeline Tester")
        create_case({"case_id": "INC-2026-003", "title": "Three-alert timeline", "owner": "Analyst", "status": "Open"},
                    [item["alert_id"] for item in selected], self.db_path, actor="Analyst")
        timeline = build_case_timeline("INC-2026-003", self.db_path)
        self.assertEqual([item["alert_id"] for item in timeline["timeline"]], ["ALT-1001", "ALT-1002", "ALT-1003"])
        self.assertEqual(timeline["warning_section"]["count"], 0)


class SeparateFilterFunctionTests(ProjectTestCase):
    """Brief, Project 1 roadmap step 5: separate functions for date, severity, host, user and classification."""

    def test_each_filter_function_returns_only_matching_alerts(self) -> None:
        from datetime import date
        from triage_logic import (filter_by_classification, filter_by_date, filter_by_host, filter_by_severity,
                                  filter_by_user)

        self.import_demo()
        update_alert("ALT-1001", {"classification": "True Positive"}, self.db_path, actor="Analyst")
        alerts = get_alerts(self.db_path)
        self.assertTrue(all(a["host"] == "FIN-LAPTOP-12" for a in filter_by_host(alerts, "fin-laptop-12")))
        self.assertEqual(len(filter_by_host(alerts, "FIN-LAPTOP-12")), 6)
        self.assertTrue(all(a["username"] == "a.hassan" for a in filter_by_user(alerts, "a.hassan")))
        self.assertEqual(len(filter_by_severity(alerts, "Critical")), sum(a["current_severity"] == "Critical" for a in alerts))
        self.assertEqual([a["alert_id"] for a in filter_by_classification(alerts, "True Positive")], ["ALT-1001"])
        on_day = filter_by_date(alerts, date(2026, 12, 7), date(2026, 12, 7))
        self.assertEqual(len(on_day), 34)  # the two alerts with missing / malformed timestamps are excluded
        self.assertEqual(filter_by_date(alerts, date(2026, 12, 8), date(2026, 12, 9)), [])


class TC06ReportAccuracy(ProjectTestCase):
    def test_TC_06_technical_and_executive_exports_match_database(self) -> None:
        self.import_demo()
        ids = [f"ALT-{1000 + i}" for i in range(1, 6)]
        create_case({"case_id": "INC-2026-001", "title": "FIN Endpoint Investigation", "owner": "TC-06 Analyst",
                     "status": "In Progress", "created_at": "2026-12-07T08:50:00Z", "updated_at": "2026-12-07T08:50:00Z",
                     "next_review_action": "Validate the affected endpoint and assess lateral movement."}, ids, self.db_path, actor="TC-06 Analyst")
        add_note("case", "INC-2026-001", "TC-06 Analyst", "Reviewed five stages and escalated for validation.", "2026-12-07T08:55:00Z", self.db_path)
        md = export_technical_dossier_md("INC-2026-001", self.db_path, actor="TC-06 Analyst")
        tech_html = export_technical_dossier_html("INC-2026-001", self.db_path, actor="TC-06 Analyst")
        json_text = export_technical_dossier_json("INC-2026-001", self.db_path, actor="TC-06 Analyst")
        exec_html = export_executive_brief_html("INC-2026-001", self.db_path, actor="TC-06 Analyst")
        dossier = json.loads(json_text)
        case = get_case("INC-2026-001", self.db_path)
        self.assertIn("FIN Endpoint Investigation", md)
        self.assertIn(str(case["risk_score"]), md)
        self.assertIn("raw_hash_sha256", json_text)
        self.assertIn("T1566.001", md)
        self.assertIn("Validate the affected endpoint", md)
        self.assertEqual(dossier["case_metadata"]["risk_score"], case["risk_score"])
        self.assertIn("Technical Investigation Dossier", tech_html)
        self.assertIn("Full Audit Log History", tech_html)
        self.assertIn("Business Impact Assessment", exec_html)
        self.assertIn("MITRE Kill-Chain Stages", exec_html)
        self.assertIn("Containment Playbook Recommendations", exec_html)
        actions = [item["action"] for item in get_audit_logs(self.db_path, limit=100)]
        self.assertIn("EXPORT_TECHNICAL_DOSSIER_MD", actions)
        self.assertIn("EXPORT_TECHNICAL_DOSSIER_HTML", actions)
        self.assertIn("EXPORT_TECHNICAL_DOSSIER_JSON", actions)
        self.assertIn("EXPORT_EXECUTIVE_BRIEF_HTML", actions)


class TC07CorrelationAndRisk(ProjectTestCase):
    def test_TC_07_four_unlinked_alerts_cluster_within_45_minutes_and_score_deterministically(self) -> None:
        chain = sample_records()[:4]
        ingest_records(chain, self.db_path, file_name="TC-07-four-stage-cluster.csv", actor="TC-07 Importer")
        clusters = find_alert_clusters(time_window_minutes=45, min_alerts=4, db_path=str(self.db_path))
        candidate = next(item for item in clusters if item["pivot_type"] == "User" and item["pivot_value"] == "a.hassan")
        expected_ids = ["ALT-1001", "ALT-1002", "ALT-1003", "ALT-1004"]
        self.assertEqual(candidate["alert_ids"], expected_ids)
        self.assertIn("4 unlinked alerts share User a.hassan within 24 minutes", candidate["correlation_reason"])
        case_id = create_case({"case_id": "INC-2026-001", "title": "Correlated a.hassan activity", "owner": "TC-07 Analyst",
                               "status": "Open", "created_at": "2026-12-07T09:00:00Z", "updated_at": "2026-12-07T09:00:00Z"},
                              candidate["alert_ids"], self.db_path, actor="TC-07 Analyst")
        linked = get_case_alerts(case_id, self.db_path)
        score_a = calculate_case_risk_score(linked)
        score_b = calculate_case_risk_score(linked)
        self.assertEqual(score_a["risk_score"], score_b["risk_score"])
        self.assertEqual(score_a["risk_breakdown"], score_b["risk_breakdown"])
        self.assertEqual(len(linked), 4)
        self.assertEqual(get_case(case_id, self.db_path)["risk_score"], score_a["risk_score"])


class DatabaseSchemaTests(ProjectTestCase):
    def test_five_relational_tables_and_canonical_columns(self) -> None:
        with closing(get_connection(self.db_path)) as con:
            tables = {row[0] for row in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
            self.assertEqual(tables, {"alerts", "cases", "case_alerts", "notes", "audit_log"})
            expected = {
                "alerts": {"alert_id", "timestamp_raw", "timestamp_norm", "timestamp_valid", "analyst_severity", "raw_hash_sha256", "raw_record_json", "ingested_at", "updated_at"},
                "cases": {"case_id", "priority_score", "priority_tier", "executive_summary", "next_review_action"},
                "case_alerts": {"case_id", "alert_id", "linked_by", "linked_at"},
                "notes": {"alert_id", "case_id", "author", "note_type", "note_text", "created_at"},
                "audit_log": {"analyst_name", "entity_type", "entity_id", "old_value", "new_value", "previous_hash", "entry_hash"},
            }
            for table, fields in expected.items():
                columns = {row[1] for row in con.execute(f"PRAGMA table_info({table})")}
                self.assertTrue(fields.issubset(columns), f"Missing {table} columns: {fields-columns}")

    def test_legacy_four_table_database_migrates_without_losing_records(self) -> None:
        legacy = self.root / "legacy.db"
        con = sqlite3.connect(legacy)
        con.executescript("""
        CREATE TABLE alerts(alert_id TEXT PRIMARY KEY,timestamp TEXT,timestamp_valid INTEGER,source TEXT,username TEXT,host TEXT,source_ip TEXT,event_type TEXT,description TEXT,severity_hint TEXT,current_severity TEXT,classification TEXT,status TEXT,mitre_tactic TEXT,mitre_technique TEXT,sha256_hash TEXT,raw_json TEXT,case_id TEXT);
        CREATE TABLE cases(case_id TEXT PRIMARY KEY,title TEXT,owner TEXT,status TEXT,risk_score INTEGER,risk_breakdown TEXT,created_at TEXT,updated_at TEXT,next_review_action TEXT);
        CREATE TABLE notes(note_id INTEGER PRIMARY KEY AUTOINCREMENT,target_type TEXT,target_id TEXT,analyst_name TEXT,note_text TEXT,created_at TEXT);
        CREATE TABLE audit_log(log_id INTEGER PRIMARY KEY AUTOINCREMENT,timestamp TEXT,actor TEXT,action TEXT,target_id TEXT,details TEXT);
        INSERT INTO cases VALUES('LEGACY-CASE','Legacy case','Analyst','Open',20,'legacy risk','now','now','Review');
        INSERT INTO alerts VALUES('LEGACY-1','2026-12-07T08:00:00Z',1,'EDR','user','host','192.0.2.8','suspicious_powershell','legacy','High','High','Unclassified','New','Execution','T1059.001','abc','{}','LEGACY-CASE');
        INSERT INTO audit_log(timestamp,actor,action,target_id,details) VALUES('2026-12-07T08:00:00Z','Analyst','OLD_ACTION','LEGACY-CASE','{}');
        """)
        con.commit(); con.close()
        init_db(legacy)
        self.assertEqual(len(get_case_alerts("LEGACY-CASE", legacy)), 1)
        self.assertEqual(get_alert("LEGACY-1", legacy)["case_id"], "LEGACY-CASE")
        self.assertTrue(verify_audit_chain(legacy)["valid"])

    def test_clean_operational_reset_preserves_audit_history(self) -> None:
        ingest_records([row("RESET-1")], self.db_path, actor="Reset Test")
        create_case({"case_id": "RESET-CASE", "title": "Reset test", "status": "Open"}, ["RESET-1"], self.db_path, actor="Reset Test")
        before = len(get_audit_logs(self.db_path))
        removed = reset_operational_data(self.db_path, actor="Reset Test")
        self.assertEqual(removed["deleted_alerts"], 1)
        self.assertEqual(removed["deleted_cases"], 1)
        self.assertEqual(get_alerts(self.db_path), [])
        self.assertEqual(get_cases(self.db_path), [])
        after = get_audit_logs(self.db_path)
        self.assertGreater(len(after), before)
        self.assertEqual(after[0]["action"], "RESET_OPERATIONAL_DATA")
        self.assertTrue(verify_audit_chain(self.db_path)["valid"])

    def test_audit_is_append_only_and_hash_chain_verifies(self) -> None:
        log_action("Analyst", "TEST_EVENT", "SYSTEM-1", {"old": "a", "new": "b"}, "2026-12-07T08:00:00Z", self.db_path)
        self.assertTrue(verify_audit_chain(self.db_path)["valid"])
        with self.assertRaises(sqlite3.IntegrityError):
            with closing(get_connection(self.db_path)) as con:
                con.execute("UPDATE audit_log SET action='TAMPERED' WHERE log_id=1")
                con.commit()


class NormalizationAndKnowledgeBaseTests(ProjectTestCase):
    def test_timestamp_normalizes_to_utc_z_and_invalid_value_is_retained(self) -> None:
        self.assertEqual(parse_timestamp("2026-12-07T10:00:00+02:00"), ("2026-12-07T08:00:00Z", 1))
        self.assertEqual(parse_timestamp("yesterday after lunch"), ("yesterday after lunch", 0))
        self.assertEqual(parse_timestamp(""), ("MISSING_TIMESTAMP", 0))

    def test_optional_defaults_hostname_uppercase_and_invalid_ip_flag(self) -> None:
        source = row("NORM-1", username="  ", host="fin-laptop-12", source_ip="not-an-ip")
        result = ingest_records([source], self.db_path)
        stored = get_alert("NORM-1", self.db_path)
        self.assertTrue(result["success"])
        self.assertEqual(stored["username"], "Unknown")
        self.assertEqual(stored["host"], "FIN-LAPTOP-12")
        self.assertEqual(stored["source_ip"], "not-an-ip")
        self.assertEqual(stored["source_ip_valid"], 0)
        self.assertEqual(result["invalid_ip_count"], 1)

    def test_exactly_ten_local_mitre_playbooks_and_triage_steps(self) -> None:
        playbooks = json.loads(PLAYBOOKS_PATH.read_text(encoding="utf-8"))
        self.assertEqual(len(playbooks), 10)
        for event_type, item in playbooks.items():
            self.assertTrue(item["mitre_tactic"], event_type)
            self.assertTrue(item["mitre_technique"], event_type)
            self.assertEqual(len(item["false_positive_checks"]), 3, event_type)
            self.assertEqual(len(item["containment_steps"]), 2, event_type)

    def test_playbook_mapping_for_pdf_example_and_ten_events(self) -> None:
        ingest_records([row("MITRE-1", event_type="suspicious_powershell")], self.db_path)
        stored = get_alert("MITRE-1", self.db_path)
        self.assertIn("T1059.001", stored["mitre_technique"])
        self.assertIn("Execution", stored["mitre_tactic"])

    def test_brief_style_event_type_names_map_to_mitre(self) -> None:
        # SF-2 example from the brief: PowerShell_Encoded_Cmd -> Execution / T1059.001.
        ingest_records([
            row("ALIAS-1", event_type="PowerShell_Encoded_Cmd"),
            row("ALIAS-2", event_type="Phishing_Attachment_Exec"),
            row("ALIAS-3", event_type="Brute_Force_RDP"),
        ], self.db_path)
        self.assertIn("T1059.001", get_alert("ALIAS-1", self.db_path)["mitre_technique"])
        self.assertIn("Execution", get_alert("ALIAS-1", self.db_path)["mitre_tactic"])
        self.assertIn("T1566.001", get_alert("ALIAS-2", self.db_path)["mitre_technique"])
        self.assertIn("T1110.001", get_alert("ALIAS-3", self.db_path)["mitre_technique"])

    def test_bundled_malformed_demo_file_is_rejected_without_writes(self) -> None:
        result = ingest_file(DATA / "malformed_alerts_demo.csv", self.db_path, actor="Demo Analyst")
        self.assertFalse(result["success"])
        self.assertIn("source", result["error"])
        self.assertIn("severity_hint", result["error"])
        self.assertEqual(get_alerts(self.db_path), [])

    def test_note_type_is_persisted(self) -> None:
        ingest_records([row("NOTE-1")], self.db_path)
        add_note("alert", "NOTE-1", "Analyst", "Escalated to tier 2.", "2026-12-07T08:30:00Z", self.db_path, note_type="Escalation")
        self.assertEqual(get_notes("alert", "NOTE-1", self.db_path)[0]["note_type"], "Escalation")

    def test_dataset_has_36_records_six_false_positives_and_five_stage_chain(self) -> None:
        records = sample_records()
        self.assertEqual(len(records), 36)
        self.assertEqual(len({item["alert_id"] for item in records}), 36)
        chain = [item for item in records if item["username"] == "a.hassan" and item["host"] == "FIN-LAPTOP-12" and item["timestamp"]]
        chain = sorted(chain, key=lambda item: item["timestamp"])
        self.assertEqual(len(chain), 6)  # Five-stage chain plus a later context event.
        attack_chain = chain[:5]
        times = [datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00")) for item in attack_chain]
        self.assertLessEqual((times[-1] - times[0]).total_seconds(), 45 * 60)
        self.assertTrue(all("stage" in item["description"] for item in attack_chain))
        benign = [item for item in records if "FALSE POSITIVE" in item["description"]]
        self.assertGreaterEqual(len(benign), 6)
        self.assertEqual(sum(not item["timestamp"] or item["timestamp"] == "yesterday after lunch" for item in records), 2)

    def test_duplicate_alert_ids_skipped_without_overwriting_analyst_work(self) -> None:
        initial = row("DUP-1", description="first evidence")
        ingest_records([initial], self.db_path)
        update_alert("DUP-1", {"classification": "True Positive"}, self.db_path, actor="Analyst")
        duplicate = row("DUP-1", description="replacement attempt")
        result = ingest_records([duplicate], self.db_path)
        self.assertEqual(result["imported_count"], 0)
        self.assertEqual(result["skipped_count"], 1)
        self.assertEqual(get_alert("DUP-1", self.db_path)["description"], "first evidence")
        self.assertEqual(get_alert("DUP-1", self.db_path)["classification"], "True Positive")


class CaseLifecycleAndCorrelationTests(ProjectTestCase):
    def test_case_alerts_link_table_is_canonical_and_scores_recalculate(self) -> None:
        ingest_records([row("LINK-1", severity_hint="Critical"), row("LINK-2", timestamp="2026-12-07T08:10:00Z", severity_hint="High", source="Firewall")], self.db_path)
        create_case({"case_id": "LINK-CASE", "title": "Link test", "owner": "Analyst", "status": "Open"}, ["LINK-1"], self.db_path)
        attach_alerts_to_case("LINK-CASE", ["LINK-2"], self.db_path, actor="Analyst")
        linked_alerts = get_case_alerts("LINK-CASE", self.db_path)
        self.assertEqual(len(linked_alerts), 2)
        self.assertTrue(all(item.get("first_response_at") for item in linked_alerts))
        with closing(get_connection(self.db_path)) as con:
            self.assertEqual(con.execute("SELECT COUNT(*) FROM case_alerts WHERE case_id='LINK-CASE'").fetchone()[0], 2)
        before = get_case("LINK-CASE", self.db_path)["risk_score"]
        update_alert("LINK-2", {"classification": "True Positive"}, self.db_path, actor="Analyst")
        after = get_case("LINK-CASE", self.db_path)["risk_score"]
        self.assertGreater(after, before)
        self.assertTrue(remove_alert_from_case("LINK-2", self.db_path, case_id="LINK-CASE", actor="Analyst"))
        self.assertEqual(len(get_case_alerts("LINK-CASE", self.db_path)), 1)

    def test_correlation_excludes_bad_timestamps_and_linked_alerts(self) -> None:
        self.import_demo()
        create_case({"case_id": "LINKED", "title": "linked", "status": "Open"}, ["ALT-1001"], self.db_path)
        clusters = find_alert_clusters(time_window_minutes=45, min_alerts=2, db_path=str(self.db_path))
        ids = {alert_id for cluster in clusters for alert_id in cluster["alert_ids"]}
        self.assertNotIn("ALT-1001", ids)
        self.assertNotIn("ALT-1027", ids)
        self.assertNotIn("ALT-1028", ids)

    def test_risk_formula_clamps_and_returns_explainable_components(self) -> None:
        alerts = [
            {"current_severity": "Critical", "source": "EDR", "classification": "True Positive", "host": "FIN-LAPTOP-12"},
            {"current_severity": "High", "source": "Firewall", "classification": "Unclassified", "host": "FIN-LAPTOP-12"},
            {"current_severity": "Medium", "source": "SIEM", "classification": "Unclassified", "host": "FIN-LAPTOP-12"},
        ]
        result = calculate_case_risk_score(alerts, critical_assets=["FIN-LAPTOP-12"])
        self.assertEqual(result["risk_score"], 90)
        self.assertEqual(result["priority_tier"], "P1 - Critical")
        self.assertIn("Source/tool diversity", result["risk_breakdown"])
        self.assertIn("Critical asset match", result["risk_breakdown"])
        fp = calculate_case_risk_score([{**alerts[0], "classification": "False Positive"}], critical_assets=[])
        self.assertEqual(fp["risk_score"], 20)


class SLATests(ProjectTestCase):
    def test_severity_sla_targets_and_first_response(self) -> None:
        expected = {"Critical": 15, "High": 60, "Medium": 240, "Low": 1440}
        fixed_now = datetime(2026, 12, 7, 8, 0, tzinfo=timezone.utc)
        for severity, target in expected.items():
            alert = {"current_severity": severity, "ingested_at": "2026-12-07T08:00:00Z"}
            result = calculate_sla_metrics(alert, now=fixed_now)
            self.assertEqual(result["target_minutes"], target)
            self.assertEqual(result["status"], "On Track")
        late = calculate_sla_metrics({"current_severity": "Critical", "ingested_at": "2026-12-07T08:00:00Z"}, now=fixed_now + timedelta(minutes=16))
        self.assertTrue(late["breached"])
        met = calculate_sla_metrics({"current_severity": "High", "ingested_at": "2026-12-07T08:00:00Z", "first_response_at": "2026-12-07T08:20:00Z"}, now=fixed_now + timedelta(minutes=25))
        self.assertEqual(met["status"], "Met")


class RandomDatasetGeneratorTests(ProjectTestCase):
    """Every generated dataset must meet the brief (section 1C, page 2, page 3) and be new."""

    def test_generated_dataset_meets_brief_and_is_new_every_time(self) -> None:
        import ipaddress
        from ingestion import generate_random_dataset

        first = generate_random_dataset(seed=1, now=datetime(2026, 12, 7, 18, 0, tzinfo=timezone.utc))
        second = generate_random_dataset(seed=2, now=datetime(2026, 12, 7, 18, 5, tzinfo=timezone.utc))
        self.assertTrue(all(len(generate_random_dataset(seed=s)) >= 30 for s in range(200)), "brief requires 30+ records")
        self.assertEqual(len({r["alert_id"] for r in first}), len(first))
        self.assertFalse({r["alert_id"] for r in first} & {r["alert_id"] for r in second}, "IDs must never repeat")
        self.assertNotEqual([r["timestamp"] for r in first[:10]], [r["timestamp"] for r in second[:10]])
        self.assertEqual(set(first[0]), set(FIELDS))

        # Five-stage chain on a.hassan / FIN-LAPTOP-12 inside 45 minutes.
        chain = sorted((r for r in first if r["username"] == "a.hassan" and r["host"] == "FIN-LAPTOP-12"), key=lambda r: r["timestamp"])
        self.assertEqual(len(chain), 5)
        times = [datetime.fromisoformat(r["timestamp"].replace("Z", "+00:00")) for r in chain]
        self.assertLessEqual((times[-1] - times[0]).total_seconds(), 45 * 60)

        # Sensors from page 3, false positives, brute force and edge cases.
        self.assertTrue({r["source"] for r in first} <= {"Firewall", "EDR", "Windows_Security", "VPN_Gateway", "IDS", "Email_Gateway"})
        self.assertGreaterEqual(sum("FALSE POSITIVE" in r["description"] for r in first), 4)
        self.assertGreaterEqual(sum(r["event_type"] == "Brute_Force_RDP" and "#" in r["description"] for r in first), 4)
        self.assertEqual(sum(r["timestamp"] in ("", "yesterday after lunch") for r in first), 2)
        self.assertTrue(any(not r["host"] for r in first) and any(not r["username"] for r in first))

        # Only RFC 5737 documentation or RFC 1918 private addresses.
        allowed = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8")]
        for record in first:
            if record["source_ip"]:
                self.assertTrue(any(ipaddress.ip_address(record["source_ip"]) in net for net in allowed), record["source_ip"])

    def test_generated_dataset_imports_maps_mitre_and_correlates(self) -> None:
        from ingestion import generate_random_dataset

        records = generate_random_dataset(seed=7)
        result = ingest_records(records, self.db_path, actor="Generator Test")
        self.assertTrue(result["success"])
        self.assertEqual(result["imported_count"], len(records))
        self.assertFalse([a["alert_id"] for a in get_alerts(self.db_path) if a["mitre_tactic"] == "Unmapped"])
        clusters = find_alert_clusters(time_window_minutes=60, min_alerts=2, db_path=str(self.db_path))
        self.assertTrue(any(c["pivot_value"] == "a.hassan" and c["alert_count"] == 5 for c in clusters))


class OfflineAndCompatibilityTests(ProjectTestCase):
    def test_pdf_named_compatibility_modules_import(self) -> None:
        import database as pdf_database
        import ingestion as pdf_ingestion
        import correlation_engine as pdf_correlation
        import triage_logic as pdf_triage
        import case_manager as pdf_case_manager
        self.assertTrue(callable(pdf_database.init_db))
        self.assertTrue(callable(pdf_ingestion.ingest_file))
        self.assertTrue(callable(pdf_correlation.find_alert_clusters))
        self.assertTrue(callable(pdf_triage.filter_alerts))
        self.assertTrue(callable(pdf_case_manager.export_executive_brief_html))

    def test_local_project_has_required_alias_data_and_dependencies(self) -> None:
        self.assertTrue((ROOT / "knowledge_base" / "mitre_playbooks.json").exists())
        self.assertTrue((DATA / "synthetic_alerts.csv").exists())
        self.assertTrue((DATA / "synthetic_alerts.json").exists())
        requirements = (ROOT / "requirements.txt").read_text(encoding="utf-8").lower()
        for package in ("streamlit", "pandas", "plotly", "pytest"):
            self.assertIn(package, requirements)
        config = (ROOT / ".streamlit" / "config.toml").read_text(encoding="utf-8")
        self.assertIn("gatherUsageStats = false", config)

    def test_ingestion_and_export_actions_are_audited(self) -> None:
        self.import_demo()
        create_case({"case_id": "AUDIT-CASE", "title": "Audit", "status": "Open"}, ["ALT-1001"], self.db_path)
        export_technical_dossier_md("AUDIT-CASE", self.db_path, actor="Audit Analyst")
        actions = {item["action"] for item in get_audit_logs(self.db_path, limit=100)}
        self.assertIn("INGEST_ALERTS", actions)
        self.assertIn("EXPORT_TECHNICAL_DOSSIER_MD", actions)
        self.assertTrue(verify_audit_chain(self.db_path)["valid"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
