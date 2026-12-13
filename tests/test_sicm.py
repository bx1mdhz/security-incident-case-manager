"""Tests for the Security Incident Case Manager."""
import os
import sys
from datetime import datetime, timedelta

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import cases as casemod
import cli
import db as dbmod
import demo_data
import evidence as ev
import reports as rep
import sla
import tasks as taskmod
import timeline

NOW = datetime(2026, 12, 13, 10, 0, 0)
HASH = "a" * 64


@pytest.fixture()
def conn(tmp_path):
    c = dbmod.get_db(str(tmp_path / "test.db"))
    yield c
    c.close()


@pytest.fixture()
def demo(conn):
    demo_data.load_demo(conn, now=NOW)
    return conn


def make_case(conn, **kw):
    kw.setdefault("created_at", NOW - timedelta(hours=1))
    return casemod.create_case(conn, kw.pop("title", "Test incident"),
                               **kw)


# --- cases ---------------------------------------------------------------

def test_create_case_defaults(conn):
    case = make_case(conn)
    assert case["status"] == "new"
    assert case["severity"] == "medium"
    assert case["code"].startswith("INC-2026-")


def test_case_codes_increment(conn):
    a = make_case(conn, title="One")
    b = make_case(conn, title="Two")
    assert a["code"] == "INC-2026-001"
    assert b["code"] == "INC-2026-002"


def test_create_case_requires_title(conn):
    with pytest.raises(ValueError):
        casemod.create_case(conn, "  ")


def test_create_case_rejects_bad_severity(conn):
    with pytest.raises(ValueError):
        make_case(conn, severity="urgent")


def test_case_assets_stored_and_deduped(conn):
    case = make_case(conn, assets=["srv-1", "srv-1", " laptop-2 "])
    assert casemod.list_assets(conn, case["id"]) == ["laptop-2", "srv-1"]


def test_add_asset(conn):
    case = make_case(conn)
    casemod.add_asset(conn, case["id"], "printer-01")
    assert casemod.list_assets(conn, case["id"]) == ["printer-01"]


def test_add_asset_unknown_case(conn):
    with pytest.raises(ValueError):
        casemod.add_asset(conn, 999, "x")


def test_lifecycle_full_path(conn):
    case = make_case(conn)
    for status in ["triaged", "investigating", "contained",
                   "resolved", "closed"]:
        case = casemod.set_status(conn, case["id"], status)
    assert case["status"] == "closed"
    assert case["resolved_at"] and case["closed_at"]


def test_lifecycle_illegal_jump_refused(conn):
    case = make_case(conn)
    with pytest.raises(ValueError):
        casemod.set_status(conn, case["id"], "resolved")


def test_lifecycle_backwards_refused(conn):
    case = make_case(conn)
    casemod.set_status(conn, case["id"], "triaged")
    with pytest.raises(ValueError):
        casemod.set_status(conn, case["id"], "new")


def test_reopen_resolved_case(conn):
    case = make_case(conn)
    for status in ["triaged", "investigating", "contained", "resolved"]:
        casemod.set_status(conn, case["id"], status)
    reopened = casemod.set_status(conn, case["id"], "investigating")
    assert reopened["status"] == "investigating"
    assert reopened["resolved_at"] is None


def test_set_status_unknown_case(conn):
    with pytest.raises(ValueError):
        casemod.set_status(conn, 999, "triaged")


def test_assign_owner(conn):
    case = make_case(conn)
    updated = casemod.assign_owner(conn, case["id"], "Sara")
    assert updated["owner"] == "Sara"


def test_list_filter_by_status_and_severity(conn):
    make_case(conn, title="A", severity="high")
    b = make_case(conn, title="B", severity="low")
    casemod.set_status(conn, b["id"], "triaged")
    assert [c["title"] for c in casemod.list_cases(
        conn, severity="high")] == ["A"]
    assert [c["title"] for c in casemod.list_cases(
        conn, status="triaged")] == ["B"]


def test_search_matches_title_owner_and_asset(conn):
    make_case(conn, title="VPN attack", owner="Sara",
              assets=["vpn-gw"])
    make_case(conn, title="Printer issue", owner="Omar")
    assert len(casemod.list_cases(conn, search="vpn")) == 1
    assert len(casemod.list_cases(conn, search="Sara")) == 1
    assert len(casemod.list_cases(conn, search="printer")) == 1
    assert len(casemod.list_cases(conn, search="nothing")) == 0


def test_list_sorted_critical_first(conn):
    make_case(conn, title="Low one", severity="low")
    make_case(conn, title="Critical one", severity="critical")
    titles = [c["title"] for c in casemod.list_cases(conn)]
    assert titles[0] == "Critical one"


# --- timeline ------------------------------------------------------------

def test_creation_writes_timeline_event(conn):
    case = make_case(conn)
    events = timeline.list_events(conn, case["id"])
    assert len(events) == 1
    assert events[0]["event_type"] == "created"


def test_status_change_writes_timeline_event(conn):
    case = make_case(conn)
    casemod.set_status(conn, case["id"], "triaged", actor="Sara")
    events = timeline.list_events(conn, case["id"])
    assert events[-1]["event_type"] == "status"
    assert "new -> triaged" in events[-1]["message"]


def test_add_note(conn):
    case = make_case(conn)
    timeline.add_note(conn, case["id"], "Server isolated", actor="Sara")
    assert timeline.count_events(conn, case["id"]) == 2


def test_add_note_empty_refused(conn):
    case = make_case(conn)
    with pytest.raises(ValueError):
        timeline.add_note(conn, case["id"], " ")


def test_recent_events_include_case_code(demo):
    events = timeline.recent_events(demo, limit=5)
    assert len(events) == 5
    assert all(e["case_code"].startswith("INC-") for e in events)


# --- evidence ------------------------------------------------------------

def test_add_evidence_with_hash(conn):
    case = make_case(conn)
    item = ev.add_evidence(conn, case["id"], "auth.log", "log export",
                           HASH.upper(), collected_by="Sara")
    assert item["sha256"] == HASH  # stored lower-case


def test_add_evidence_rejects_bad_hash(conn):
    case = make_case(conn)
    with pytest.raises(ValueError):
        ev.add_evidence(conn, case["id"], "x", sha256="not-a-hash")


def test_add_evidence_rejects_bad_type(conn):
    case = make_case(conn)
    with pytest.raises(ValueError):
        ev.add_evidence(conn, case["id"], "x", evidence_type="weapon")


def test_evidence_without_hash_flagged(conn):
    case = make_case(conn)
    ev.add_evidence(conn, case["id"], "screenshot.png", "screenshot")
    ev.add_evidence(conn, case["id"], "log.txt", sha256=HASH)
    missing = ev.missing_hashes(conn)
    assert [m["name"] for m in missing] == ["screenshot.png"]


def test_custody_transfer_appends_notes_and_event(conn):
    case = make_case(conn)
    item = ev.add_evidence(conn, case["id"], "disk image",
                           "disk image", HASH, collected_by="Sara",
                           custody_notes="Sealed in bag 12.")
    updated = ev.transfer_custody(conn, item["id"], "Omar",
                                  note="for analysis")
    assert "Sealed in bag 12." in updated["custody_notes"]
    assert "Transferred to Omar" in updated["custody_notes"]
    types = [e["event_type"]
             for e in timeline.list_events(conn, case["id"])]
    assert "custody" in types


def test_custody_transfer_unknown_evidence(conn):
    with pytest.raises(ValueError):
        ev.transfer_custody(conn, 999, "Omar")


def test_valid_sha256():
    assert ev.valid_sha256(HASH)
    assert not ev.valid_sha256("a" * 63)
    assert not ev.valid_sha256("g" * 64)
    assert not ev.valid_sha256("")


# --- tasks ---------------------------------------------------------------

def test_add_and_complete_task(conn):
    case = make_case(conn)
    task = taskmod.add_task(conn, case["id"], "Reset passwords",
                            assignee="Sara", due_date="2026-12-20")
    done = taskmod.set_task_status(conn, task["id"], "done")
    assert done["status"] == "done"
    assert done["completed_at"]


def test_add_task_rejects_bad_due_date(conn):
    case = make_case(conn)
    with pytest.raises(ValueError):
        taskmod.add_task(conn, case["id"], "x", due_date="20-12-2026")


def test_add_task_rejects_bad_priority(conn):
    case = make_case(conn)
    with pytest.raises(ValueError):
        taskmod.add_task(conn, case["id"], "x", priority="whenever")


def test_overdue_detection(conn):
    case = make_case(conn)
    taskmod.add_task(conn, case["id"], "Late", due_date="2026-12-10")
    taskmod.add_task(conn, case["id"], "Future", due_date="2026-12-20")
    done = taskmod.add_task(conn, case["id"], "Late but done",
                            due_date="2026-12-01")
    taskmod.set_task_status(conn, done["id"], "done")
    overdue = taskmod.overdue_tasks(conn, today="2026-12-13")
    assert [t["title"] for t in overdue] == ["Late"]


def test_task_without_due_date_never_overdue(conn):
    case = make_case(conn)
    task = taskmod.add_task(conn, case["id"], "Someday")
    assert not taskmod.is_overdue(task, today="2030-01-01")


def test_list_tasks_filter_assignee(conn):
    case = make_case(conn)
    taskmod.add_task(conn, case["id"], "A", assignee="Sara")
    taskmod.add_task(conn, case["id"], "B", assignee="Omar")
    assert len(taskmod.list_tasks(conn, assignee="Sara")) == 1


# --- SLA -----------------------------------------------------------------

def test_default_sla_targets(conn):
    targets = sla.get_targets(conn)
    assert targets["critical"] == {"response_hours": 1,
                                   "resolution_hours": 24}
    assert targets["low"]["resolution_hours"] == 336


def test_set_sla_target(conn):
    sla.set_target(conn, "high", 2, 48)
    assert sla.get_targets(conn)["high"]["resolution_hours"] == 48


def test_set_sla_target_rejects_bad_values(conn):
    with pytest.raises(ValueError):
        sla.set_target(conn, "high", 0, 48)
    with pytest.raises(ValueError):
        sla.set_target(conn, "urgent", 1, 1)


def test_open_case_past_deadline_breaches(conn):
    case = make_case(conn, severity="critical",
                     created_at=NOW - timedelta(days=2))
    assert sla.is_breached(conn, case, now=NOW)


def test_open_case_inside_deadline_ok(conn):
    case = make_case(conn, severity="critical",
                     created_at=NOW - timedelta(hours=2))
    assert not sla.is_breached(conn, case, now=NOW)
    assert sla.hours_remaining(conn, case, now=NOW) == 22.0


def test_resolved_late_counts_as_breach(conn):
    case = make_case(conn, severity="critical",
                     created_at=NOW - timedelta(days=5))
    when = NOW - timedelta(days=5)
    for status in ["triaged", "investigating", "contained", "resolved"]:
        when += timedelta(hours=12)
        case = casemod.set_status(conn, case["id"], status, at=when)
    assert sla.is_breached(conn, case, now=NOW)


def test_resolved_in_time_no_breach(conn):
    case = make_case(conn, severity="medium",
                     created_at=NOW - timedelta(days=2))
    when = NOW - timedelta(days=2)
    for status in ["triaged", "investigating", "contained", "resolved"]:
        when += timedelta(hours=6)
        case = casemod.set_status(conn, case["id"], status, at=when)
    assert not sla.is_breached(conn, case, now=NOW)


def test_at_risk_cases(conn):
    make_case(conn, title="Due soon", severity="critical",
              created_at=NOW - timedelta(hours=20))
    make_case(conn, title="Plenty of time", severity="low",
              created_at=NOW - timedelta(hours=1))
    make_case(conn, title="Already breached", severity="critical",
              created_at=NOW - timedelta(days=3))
    risk = sla.at_risk_cases(conn, now=NOW)
    assert [c["title"] for c in risk] == ["Due soon"]


# --- demo + metrics + reports -------------------------------------------

def test_demo_loads_eight_cases(demo):
    assert len(casemod.list_cases(demo)) == 8


def test_demo_is_idempotent(demo):
    result = demo_data.load_demo(demo, now=NOW)
    assert result["loaded"] is False
    assert len(casemod.list_cases(demo)) == 8


def test_demo_dashboard_stats(demo):
    stats = rep.dashboard_stats(demo, now=NOW, today="2026-12-13")
    assert stats["total_cases"] == 8
    assert stats["open_cases"] == 5
    assert stats["by_severity_open"] == {"critical": 1, "high": 2,
                                         "medium": 1, "low": 1}
    assert stats["by_status"]["closed"] == 1
    assert stats["by_status"]["new"] == 1
    assert stats["mttr_hours"] == 40.0
    assert stats["sla_breaches"] == 2
    assert stats["overdue_tasks"] == 2
    assert stats["done_tasks"] == 2
    assert stats["total_tasks"] == 8
    assert stats["evidence_count"] == 7
    assert stats["evidence_missing_hash"] == 1


def test_demo_all_labelled_demo(demo):
    for case in casemod.list_cases(demo):
        assert "DEMO" in case["title"]


def test_markdown_report_contents(demo):
    text = rep.markdown_report(demo, now=NOW, today="2026-12-13")
    assert "# Security Incident Report" in text
    assert "SLA breaches: 2" in text
    assert "BREACHED" in text
    assert "BY: KADIM Mohamed" in text


def test_case_markdown_contents(demo):
    case = casemod.list_cases(demo, severity="critical")[0]
    text = rep.case_markdown(demo, case["id"], now=NOW)
    assert case["code"] in text
    assert "## Timeline" in text
    assert "## Evidence" in text
    assert "## Response tasks" in text


def test_case_markdown_unknown_case(conn):
    with pytest.raises(ValueError):
        rep.case_markdown(conn, 999)


def test_cases_csv(demo):
    text = rep.cases_csv(demo, now=NOW)
    lines = text.strip().splitlines()
    assert lines[0].startswith("code,title,severity")
    assert len(lines) == 9  # header + 8 cases
    assert ",yes" in text  # at least one breached row


def test_tasks_csv_overdue_flag(demo):
    text = rep.tasks_csv(demo, today="2026-12-13")
    assert text.count(",yes,") == 2


def test_evidence_csv(demo):
    text = rep.evidence_csv(demo)
    assert len(text.strip().splitlines()) == 8  # header + 7 items


def test_empty_dashboard_stats(conn):
    stats = rep.dashboard_stats(conn, now=NOW, today="2026-12-13")
    assert stats["total_cases"] == 0
    assert stats["mttr_hours"] is None


# --- CLI -----------------------------------------------------------------

def test_cli_init_demo_and_stats(tmp_path, capsys):
    db_path = str(tmp_path / "cli.db")
    assert cli.main(["init", "--demo"], db_path=db_path) == 0
    assert "8 DEMO cases" in capsys.readouterr().out
    assert cli.main(["stats"], db_path=db_path) == 0
    out = capsys.readouterr().out
    assert "8 total" in out
    assert "SLA breaches:" in out


def test_cli_add_list_and_status(tmp_path, capsys):
    db_path = str(tmp_path / "cli.db")
    assert cli.main(["add", "CLI incident", "--severity", "high",
                     "--owner", "Sara"], db_path=db_path) == 0
    out = capsys.readouterr().out
    assert "Created INC-" in out
    code = out.split()[1].rstrip(":")
    assert cli.main(["set-status", code, "triaged", "--by", "Sara"],
                    db_path=db_path) == 0
    assert "now triaged" in capsys.readouterr().out
    assert cli.main(["list", "--status", "triaged"],
                    db_path=db_path) == 0
    assert "CLI incident" in capsys.readouterr().out


def test_cli_illegal_status_returns_error(tmp_path, capsys):
    db_path = str(tmp_path / "cli.db")
    cli.main(["add", "X"], db_path=db_path)
    code = capsys.readouterr().out.split()[1].rstrip(":")
    assert cli.main(["set-status", code, "closed"],
                    db_path=db_path) == 1
    assert "Error" in capsys.readouterr().err


def test_cli_report_and_csv_files(tmp_path, capsys):
    db_path = str(tmp_path / "cli.db")
    cli.main(["init", "--demo"], db_path=db_path)
    report = tmp_path / "report.md"
    assert cli.main(["report", "--output", str(report)],
                    db_path=db_path) == 0
    assert "Security Incident Report" in report.read_text()
    csv_file = tmp_path / "cases.csv"
    assert cli.main(["export-csv", "cases", "--output", str(csv_file)],
                    db_path=db_path) == 0
    assert "code,title" in csv_file.read_text()


def test_cli_tasks_overdue(tmp_path, capsys):
    db_path = str(tmp_path / "cli.db")
    cli.main(["init", "--demo"], db_path=db_path)
    capsys.readouterr()
    assert cli.main(["tasks", "--overdue"], db_path=db_path) == 0
    assert "OVERDUE" in capsys.readouterr().out


# --- Flask UI ------------------------------------------------------------

@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("SICM_DB", str(tmp_path / "web.db"))
    import app as appmod
    appmod.dbmod.DEFAULT_DB = str(tmp_path / "web.db")
    appmod.app.config["TESTING"] = True
    with appmod.app.test_client() as c:
        yield c


def test_flask_dashboard_and_demo(client):
    assert client.get("/").status_code == 200
    assert client.post("/demo").status_code == 302
    page = client.get("/").get_data(as_text=True)
    assert "open cases" in page
    assert "SLA breaches" in page
    assert "KADIM Mohamed" in page


def test_flask_cases_search_and_detail(client):
    client.post("/demo")
    page = client.get("/cases?q=vpn").get_data(as_text=True)
    assert "VPN" in page
    assert "Printer" not in page
    detail = client.get("/cases/1").get_data(as_text=True)
    assert "Timeline" in detail
    assert "chain of custody" in detail.lower()


def test_flask_create_case_and_move_status(client):
    resp = client.post("/cases", data={
        "title": "Web incident", "severity": "high", "owner": "Sara",
        "source": "email", "assets": "srv-1, srv-2",
        "description": "test"})
    assert resp.status_code == 302
    detail = client.get(resp.headers["Location"]).get_data(as_text=True)
    assert "Web incident" in detail
    assert "srv-1" in detail
    resp = client.post("/cases/1/status", data={"status": "triaged"})
    assert resp.status_code == 302
    assert "triaged" in client.get("/cases/1").get_data(as_text=True)


def test_flask_illegal_status_400(client):
    client.post("/cases", data={"title": "X", "severity": "low"})
    resp = client.post("/cases/1/status", data={"status": "closed"})
    assert resp.status_code == 400


def test_flask_tasks_history_reports(client):
    client.post("/demo")
    assert client.get("/tasks").status_code == 200
    assert "OVERDUE" in client.get("/tasks").get_data(as_text=True)
    assert client.get("/history").status_code == 200
    assert client.get("/reports").status_code == 200
    md = client.get("/reports/incidents.md")
    assert md.status_code == 200
    assert "Security Incident Report" in md.get_data(as_text=True)
    csv_resp = client.get("/reports/cases.csv")
    assert "code,title" in csv_resp.get_data(as_text=True)
    assert client.get("/reports/tasks.csv").status_code == 200
    assert client.get("/reports/evidence.csv").status_code == 200
    assert client.get("/cases/1/report.md").status_code == 200


def test_flask_unknown_case_404(client):
    assert client.get("/cases/999").status_code == 404


def test_flask_add_evidence_and_task(client):
    client.post("/cases", data={"title": "X", "severity": "medium"})
    resp = client.post("/cases/1/evidence", data={
        "name": "log.txt", "evidence_type": "log export",
        "sha256": HASH, "collected_by": "Sara", "location": "Safe",
        "custody_notes": "Sealed"})
    assert resp.status_code == 302
    resp = client.post("/cases/1/tasks", data={
        "title": "Contain it", "assignee": "Sara",
        "due_date": "2026-12-20", "priority": "high"})
    assert resp.status_code == 302
    detail = client.get("/cases/1").get_data(as_text=True)
    assert "log.txt" in detail
    assert "Contain it" in detail
    bad = client.post("/cases/1/evidence", data={
        "name": "bad", "sha256": "xyz"})
    assert bad.status_code == 400
