"""Demo data — fictional Atlas IT Services, Agadir (all DEMO).

8 invented incidents across every severity and status, with timeline
events, evidence (fake hashes), response tasks (some overdue) and at
least one SLA breach, so the dashboard shows real numbers at once.
Dates are relative to load time so overdue/breach states stay true.
"""
import hashlib
from datetime import datetime, timedelta, timezone

import cases as casemod
import evidence as ev
import tasks as taskmod
import timeline


def _hash(label):
    return hashlib.sha256(f"DEMO-{label}".encode()).hexdigest()


def _advance(conn, case, statuses, start, step_hours=3, actor=""):
    when = start
    for status in statuses:
        when = when + timedelta(hours=step_hours)
        casemod.set_status(conn, case["id"], status, actor=actor,
                           at=when)
    return when


def load_demo(conn, now=None):
    now = now or datetime.now(timezone.utc).replace(tzinfo=None).replace(microsecond=0)
    if casemod.list_cases(conn):
        return {"loaded": False, "reason": "cases already exist"}

    # 1. Critical, investigating, SLA breached (created 3 days ago,
    #    critical resolution target is 24h), overdue task.
    c1 = casemod.create_case(
        conn, "DEMO: Ransomware note found on file server",
        severity="critical", owner="Sara Benali (DEMO)",
        source="user report",
        description="DEMO: Staff found a ransom note on the shared"
                    " drive. Server isolated; backups being checked."
                    " No payment made.",
        assets=["fileserver-01 (DEMO)", "shared drive (DEMO)"],
        created_at=now - timedelta(days=3))
    _advance(conn, c1, ["triaged", "investigating"],
             now - timedelta(days=3), actor="Sara Benali (DEMO)")
    timeline.add_note(conn, c1["id"],
                      "DEMO: Server disconnected from network,"
                      " photos of the note taken.",
                      actor="Sara Benali (DEMO)",
                      at=now - timedelta(days=3, hours=-2))
    ev.add_evidence(conn, c1["id"], "DEMO ransom-note.txt copy",
                    "file", _hash("ransom-note"),
                    collected_by="Sara Benali (DEMO)",
                    collected_at=now - timedelta(days=3, hours=-3),
                    location="Evidence safe, Agadir office (DEMO)",
                    custody_notes="Collected from isolated server.")
    ev.add_evidence(conn, c1["id"], "DEMO server log export",
                    "log export", _hash("server-logs"),
                    collected_by="Yassine El Amrani (DEMO)",
                    collected_at=now - timedelta(days=2),
                    location="Encrypted evidence drive (DEMO)")
    taskmod.add_task(conn, c1["id"], "DEMO: Verify last clean backup",
                     assignee="Yassine El Amrani (DEMO)",
                     due_date=(now - timedelta(days=1)).date().isoformat(),
                     priority="critical", at=now - timedelta(days=3))
    taskmod.add_task(conn, c1["id"], "DEMO: Reset all domain passwords",
                     assignee="Sara Benali (DEMO)",
                     due_date=(now + timedelta(days=1)).date().isoformat(),
                     priority="high", at=now - timedelta(days=2))

    # 2. High, contained, within SLA.
    c2 = casemod.create_case(
        conn, "DEMO: Phishing email with fake invoice attachment",
        severity="high", owner="Yassine El Amrani (DEMO)",
        source="email",
        description="DEMO: Accounting received a fake supplier invoice."
                    " One user opened it; mailbox rules checked.",
        assets=["accounting-pc-02 (DEMO)", "mailbox compta (DEMO)"],
        created_at=now - timedelta(hours=20))
    _advance(conn, c2, ["triaged", "investigating", "contained"],
             now - timedelta(hours=20), step_hours=2,
             actor="Yassine El Amrani (DEMO)")
    ev.add_evidence(conn, c2["id"], "DEMO phishing email (.eml)",
                    "email", _hash("phishing-eml"),
                    collected_by="Yassine El Amrani (DEMO)",
                    collected_at=now - timedelta(hours=18),
                    location="Evidence mailbox (DEMO)")
    t = taskmod.add_task(conn, c2["id"],
                         "DEMO: Block sender domain at mail gateway",
                         assignee="Yassine El Amrani (DEMO)",
                         due_date=now.date().isoformat(),
                         priority="high", at=now - timedelta(hours=18))
    taskmod.set_task_status(conn, t["id"], "done",
                            at=now - timedelta(hours=15))
    taskmod.add_task(conn, c2["id"],
                     "DEMO: Brief accounting team on invoice checks",
                     assignee="Sara Benali (DEMO)",
                     due_date=(now + timedelta(days=3)).date().isoformat(),
                     priority="medium", at=now - timedelta(hours=10))

    # 3. Medium, resolved inside SLA (feeds MTTR).
    c3 = casemod.create_case(
        conn, "DEMO: Lost laptop reported by sales team",
        severity="medium", owner="Sara Benali (DEMO)",
        source="phone",
        description="DEMO: Laptop left in a taxi in Agadir. Disk was"
                    " encrypted; accounts disabled the same day.",
        assets=["laptop-sales-07 (DEMO)"],
        created_at=now - timedelta(days=6))
    _advance(conn, c3, ["triaged", "investigating", "contained",
                        "resolved"],
             now - timedelta(days=6), step_hours=10,
             actor="Sara Benali (DEMO)")
    ev.add_evidence(conn, c3["id"], "DEMO asset record screenshot",
                    "screenshot", _hash("asset-record"),
                    collected_by="Sara Benali (DEMO)",
                    collected_at=now - timedelta(days=6, hours=-4),
                    location="Case folder (DEMO)")
    t = taskmod.add_task(conn, c3["id"], "DEMO: Disable user accounts",
                         assignee="Sara Benali (DEMO)",
                         due_date=(now - timedelta(days=5)).date().isoformat(),
                         priority="high", at=now - timedelta(days=6))
    taskmod.set_task_status(conn, t["id"], "done",
                            at=now - timedelta(days=5, hours=2))

    # 4. Low, closed.
    c4 = casemod.create_case(
        conn, "DEMO: Suspicious USB stick found in reception",
        severity="low", owner="Omar Haddad (DEMO)",
        source="user report",
        description="DEMO: Unlabelled USB stick handed to reception."
                    " Checked on an isolated machine: empty. Destroyed.",
        assets=["reception desk (DEMO)"],
        created_at=now - timedelta(days=12))
    _advance(conn, c4, ["triaged", "investigating", "contained",
                        "resolved", "closed"],
             now - timedelta(days=12), step_hours=8,
             actor="Omar Haddad (DEMO)")
    ev.add_evidence(conn, c4["id"], "DEMO photo of USB stick",
                    "photo", _hash("usb-photo"),
                    collected_by="Omar Haddad (DEMO)",
                    collected_at=now - timedelta(days=12, hours=-2),
                    location="Case folder (DEMO)",
                    custody_notes="Stick destroyed after check (DEMO).")

    # 5. High, new (not yet triaged), recent.
    c5 = casemod.create_case(
        conn, "DEMO: Many failed logins on VPN gateway",
        severity="high", owner="",
        source="monitoring alert",
        description="DEMO: Monitoring flagged hundreds of failed VPN"
                    " logins overnight from unfamiliar addresses.",
        assets=["vpn-gateway (DEMO)"],
        created_at=now - timedelta(hours=2))
    ev.add_evidence(conn, c5["id"], "DEMO VPN auth log excerpt",
                    "log export", "",
                    collected_by="Monitoring (DEMO)",
                    collected_at=now - timedelta(hours=2),
                    location="Monitoring console (DEMO)",
                    custody_notes="Hash still to record (DEMO).")

    # 6. Medium, triaged, overdue task.
    c6 = casemod.create_case(
        conn, "DEMO: Ex-employee account still active",
        severity="medium", owner="Omar Haddad (DEMO)",
        source="audit",
        description="DEMO: Quarterly access review found an account of"
                    " a former employee still enabled.",
        assets=["directory account (DEMO)"],
        created_at=now - timedelta(days=4))
    _advance(conn, c6, ["triaged"], now - timedelta(days=4),
             actor="Omar Haddad (DEMO)")
    taskmod.add_task(conn, c6["id"], "DEMO: Disable the account",
                     assignee="Omar Haddad (DEMO)",
                     due_date=(now - timedelta(days=2)).date().isoformat(),
                     priority="high", at=now - timedelta(days=4))
    taskmod.add_task(conn, c6["id"],
                     "DEMO: Review all leavers from last quarter",
                     assignee="Sara Benali (DEMO)",
                     due_date=(now + timedelta(days=5)).date().isoformat(),
                     priority="medium", at=now - timedelta(days=3))

    # 7. Critical, resolved but after the 24h SLA (breach history).
    c7 = casemod.create_case(
        conn, "DEMO: Website defacement attempt blocked",
        severity="critical", owner="Yassine El Amrani (DEMO)",
        source="monitoring alert",
        description="DEMO: Public website showed an unknown admin"
                    " login; site restored from backup and patched.",
        assets=["public website (DEMO)"],
        created_at=now - timedelta(days=9))
    _advance(conn, c7, ["triaged", "investigating", "contained",
                        "resolved"],
             now - timedelta(days=9), step_hours=12,
             actor="Yassine El Amrani (DEMO)")
    ev.add_evidence(conn, c7["id"], "DEMO web server access log",
                    "log export", _hash("web-log"),
                    collected_by="Yassine El Amrani (DEMO)",
                    collected_at=now - timedelta(days=8),
                    location="Encrypted evidence drive (DEMO)")

    # 8. Low, investigating.
    c8 = casemod.create_case(
        conn, "DEMO: Printer printing unknown documents",
        severity="low", owner="Omar Haddad (DEMO)",
        source="user report",
        description="DEMO: Office printer produced documents nobody"
                    " sent. Checking print queue and firmware.",
        assets=["printer-office-01 (DEMO)"],
        created_at=now - timedelta(days=1))
    _advance(conn, c8, ["triaged", "investigating"],
             now - timedelta(days=1), step_hours=4,
             actor="Omar Haddad (DEMO)")
    taskmod.add_task(conn, c8["id"], "DEMO: Update printer firmware",
                     assignee="Omar Haddad (DEMO)",
                     due_date=(now + timedelta(days=2)).date().isoformat(),
                     priority="low", at=now - timedelta(hours=12))

    conn.commit()
    return {"loaded": True, "cases": 8}
