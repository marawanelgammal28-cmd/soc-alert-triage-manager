"""Random synthetic dataset generator — a new, different dataset every time.

Built to the project brief:
  * Section 1C — synthetic data only: fictional users/hosts, RFC 5737 / RFC 1918 IPs,
    no connection to any real log source.
  * Page 2 / Prompt 1 — 30+ records with a 5-stage attack chain on user a.hassan and
    host FIN-LAPTOP-12, brute-force noise, authorised-admin false positives and
    malformed edge cases.
  * Page 3 — the brief's sensors (Firewall, EDR, Windows_Security, VPN_Gateway, IDS,
    Email_Gateway) and event-type names (Phishing_Attachment_Exec, Brute_Force_RDP,
    PowerShell_Encoded_Cmd, Privilege_Escalation, Lateral_Movement_SMB, Scheduled_Backup …).

Windows_Security alerts quote realistic Windows Event Viewer event IDs (for example
4625 = failed logon) so the data reads like real Windows telemetry, but every value
is invented. What changes on every run: alert IDs, times, the attacker address, the
timing between attack stages, and the users, hosts and mix of noise alerts and false
positives. The attack chain always targets a.hassan / FIN-LAPTOP-12, as the brief requires.
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone
from typing import Any

CHAIN_USER, CHAIN_HOST = "a.hassan", "FIN-LAPTOP-12"
USERS = ["m.samir", "r.saleh", "s.mostafa", "p.kamal", "d.youssef", "f.ahmed", "h.mohamed", "j.amin", "l.saad",
         "n.ali", "o.fathy", "k.nabil", "t.farouk", "y.gamal", "e.adel", "b.hamdy", "c.zaki", "g.rashad"]
DEPARTMENTS = ["FIN", "HR", "ENG", "MKT", "OPS", "LEGAL", "SALES"]
SERVERS = ["CORE-DC-01", "CORE-FS-02", "APP-SRV-05", "DB-PROD-01", "WEB-SRV-02", "FIN-SRV-01", "MAIL-GW-01"]
EXTERNAL_RANGES = ["192.0.2.", "198.51.100.", "203.0.113."]  # RFC 5737 documentation ranges

# Background alerts: (event_type, sensor, severity, description). Unrelated to the attack chain.
NOISE = [
    ("PowerShell_Encoded_Cmd", "EDR", "Medium", "An unsigned script launched PowerShell from a user-writable folder; owner confirmation pending."),
    ("Port_Scan", "IDS", "Medium", "A workstation probed several internal server ports outside the approved scan window."),
    ("Suspicious_DNS_Beacon", "Firewall", "Medium", "Outbound DNS TXT lookups to a newly observed domain exceeded this host's baseline."),
    ("VPN_Failed_Login", "VPN_Gateway", "Low", "A remote user mistyped their VPN password twice before a successful login."),
    ("Phishing_Attachment_Exec", "Email_Gateway", "High", "A macro-enabled document was quarantined by the mail gateway before it was opened."),
    ("Privilege_Escalation", "Windows_Security", "High", "Windows Event ID 4732: a standard account was added to the local Administrators group without a change ticket."),
    ("Brute_Force_RDP", "Windows_Security", "Medium", "Windows Event ID 4625: a single failed RDP logon (wrong password) was recorded."),
]
# Authorised activity that looks suspicious: (event_type, sensor, service account, description).
FALSE_POSITIVES = [
    ("Scheduled_Backup", "Windows_Security", "svc_backup", "FALSE POSITIVE: nightly backup job ran inside the approved backup window."),
    ("Port_Scan", "IDS", "scanner_svc", "FALSE POSITIVE: the approved vulnerability scanner ran its documented weekly subnet scan."),
    ("Authorized_Admin_Script", "EDR", "svc_sccm", "FALSE POSITIVE: signed patch-management script ran during the approved maintenance window."),
    ("Authorized_Admin_Script", "EDR", "svc_deploy", "FALSE POSITIVE: signed deployment script ran under an approved change ticket."),
    ("Scheduled_Backup", "Windows_Security", "svc_patch", "FALSE POSITIVE: configuration backup completed under a documented change."),
    ("Privilege_Escalation", "Windows_Security", "it.admin", "FALSE POSITIVE: Windows Event ID 4672 for an IT administrator during an approved maintenance session."),
]


def _stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_random_dataset(seed: int | None = None, now: datetime | None = None) -> list[dict[str, Any]]:
    """Return a new list of alert records with the same columns as data/synthetic_alerts.csv."""
    rng = random.Random(seed)
    now = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    batch = now.strftime("%y%m%d%H%M%S")  # makes every generated alert ID unique
    day_start = now - timedelta(hours=8)
    records: list[dict[str, Any]] = []

    def workstation() -> str:
        return f"{rng.choice(DEPARTMENTS)}-{rng.choice(['WS', 'LAPTOP'])}-{rng.randint(10, 99)}"

    def internal_ip() -> str:
        return f"10.20.{rng.randint(1, 60)}.{rng.randint(10, 250)}"  # RFC 1918 private range

    def external_ip() -> str:
        return f"{rng.choice(EXTERNAL_RANGES)}{rng.randint(2, 250)}"

    def random_time() -> datetime:
        return day_start + timedelta(minutes=rng.randint(0, 470))

    def add(when: datetime | str, source: str, username: str, host: str, ip: str,
            event_type: str, description: str, severity: str) -> None:
        records.append({
            "alert_id": f"GEN-{batch}-{len(records) + 1:03d}",
            "timestamp": when if isinstance(when, str) else _stamp(when),
            "source": source, "username": username, "host": host, "source_ip": ip,
            "event_type": event_type, "description": description, "severity_hint": severity,
        })

    # 1) Five-stage attack chain on a.hassan / FIN-LAPTOP-12, all within 45 minutes.
    attacker_ip = external_ip()
    target_server = rng.choice(["CORE-FS-02", "FIN-SRV-01", "DB-PROD-01"])
    moment = day_start + timedelta(minutes=rng.randint(30, 300))
    chain = [
        ("Email_Gateway", "Phishing_Attachment_Exec", "High",
         f"Stage 1/5: an unexpected invoice attachment was delivered to {CHAIN_USER} and opened on {CHAIN_HOST}."),
        ("EDR", "PowerShell_Encoded_Cmd", "High",
         "Stage 2/5: WINWORD.EXE spawned powershell.exe -EncodedCommand (Windows Event ID 4104 script block logged)."),
        ("Windows_Security", "Privilege_Escalation", "Critical",
         "Stage 3/5: Windows Event ID 4672 — special privileges were assigned to the user session without an approved request."),
        ("Windows_Security", "Lateral_Movement_SMB", "High",
         f"Stage 4/5: Windows Event ID 5140 — the account opened the ADMIN$ share on {target_server} without a change ticket."),
        ("Firewall", "Suspicious_DNS_Beacon", "Critical",
         "Stage 5/5: repeated high-entropy DNS TXT queries at a fixed interval suggest command-and-control."),
    ]
    for source, event_type, severity, description in chain:
        add(moment, source, CHAIN_USER, CHAIN_HOST, attacker_ip, event_type, description, severity)
        moment += timedelta(minutes=rng.randint(4, 10))

    # 2) Brute-force burst: one external address, one account, a few minutes.
    brute_ip = external_ip()
    brute_user = rng.choice(["it.support", "administrator", "svc_sql"])
    brute_host = rng.choice(["CORE-DC-01", "MAIL-GW-01", "APP-SRV-05"])
    moment = random_time()
    for attempt in range(1, rng.randint(4, 6) + 1):
        add(moment, "Windows_Security", brute_user, brute_host, brute_ip, "Brute_Force_RDP",
            f"Windows Event ID 4625: failed RDP logon #{attempt} for {brute_user} from {brute_ip} (logon type 10).",
            "High" if attempt >= 3 else "Medium")
        moment += timedelta(minutes=rng.randint(1, 3))

    # 3) Unrelated background alerts.
    for _ in range(rng.randint(13, 16)):  # with the other parts this guarantees 30–37 records
        event_type, source, severity, description = rng.choice(NOISE)
        add(random_time(), source, rng.choice(USERS), workstation(), internal_ip(), event_type, description, severity)

    # 4) Authorised admin activity — false positives the analyst should close.
    for event_type, source, account, description in rng.sample(FALSE_POSITIVES, k=rng.randint(4, 6)):
        add(random_time(), source, account, rng.choice(SERVERS), internal_ip(), event_type, description, "Low")

    # 5) Edge cases: missing / malformed timestamp and blank optional fields.
    add("", "Windows_Security", "svc_backup", rng.choice(SERVERS), internal_ip(), "Scheduled_Backup",
        "Edge case: the source feed sent no timestamp.", "Low")
    add("yesterday after lunch", "IDS", "scanner_svc", "SCAN-VM-02", internal_ip(), "Port_Scan",
        "Edge case: the timestamp is free text and cannot be parsed.", "Medium")
    add(random_time(), "VPN_Gateway", "", "VPN-GW-02", "", "VPN_Failed_Login",
        "Edge case: username and source IP are blank in the original feed.", "Low")
    add(random_time(), "EDR", rng.choice(USERS), "", internal_ip(), "PowerShell_Encoded_Cmd",
        "Edge case: the host field is blank and needs enrichment.", "Medium")

    records.sort(key=lambda r: r["timestamp"] or "~")  # chronological; unparseable timestamps last
    return records
