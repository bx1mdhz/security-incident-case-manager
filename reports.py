"""Metrics dashboard data + Markdown/CSV report export."""
import csv
import io
from datetime import date, datetime, timezone

import cases as casemod
import evidence as ev
import sla
import tasks as taskmod
import timeline


def dashboard_stats(conn, now=None, today=None):
    all_cases = casemod.list_cases(conn)
    open_cases = [c for c in all_cases
                  if c["status"] in casemod.OPEN_STATUSES]
    by_severity = {s: sum(1 for c in open_cases if c["severity"] == s)
                   for s in casemod.SEVERITIES}
    by_status = {s: sum(1 for c in all_cases if c["status"] == s)
                 for s in casemod.STATUSES}
    resolved = [c for c in all_cases if c["resolved_at"]]
    mttr_hours = None
    if resolved:
        total = sum(
            (datetime.fromisoformat(c["resolved_at"])
             - datetime.fromisoformat(c["created_at"])
             ).total_seconds() / 3600 for c in resolved)
        mttr_hours = round(total / len(resolved), 1)
    all_tasks = taskmod.list_tasks(conn)
    overdue = taskmod.overdue_tasks(conn, today)
    breaches = sla.breached_cases(conn, now)
    return {
        "total_cases": len(all_cases),
        "open_cases": len(open_cases),
        "resolved_cases": len(resolved),
        "closed_cases": by_status["closed"],
        "by_severity_open": by_severity,
        "by_status": by_status,
        "mttr_hours": mttr_hours,
        "total_tasks": len(all_tasks),
        "done_tasks": sum(1 for t in all_tasks
                          if t["status"] == "done"),
        "overdue_tasks": len(overdue),
        "overdue_task_list": overdue,
        "sla_breaches": len(breaches),
        "breach_list": breaches,
        "at_risk": sla.at_risk_cases(conn, now),
        "evidence_count": len(ev.list_evidence(conn)),
        "evidence_missing_hash": len(ev.missing_hashes(conn)),
        "owners": sorted({c["owner"] for c in open_cases if c["owner"]}),
    }


def _md_escape(text):
    return str(text or "").replace("|", "\\|").replace("\n", " ")


def markdown_report(conn, now=None, today=None):
    stats = dashboard_stats(conn, now, today)
    targets = sla.get_targets(conn)
    lines = [
        "# Security Incident Report",
        "",
        f"Generated: {now or datetime.now(timezone.utc).replace(tzinfo=None).isoformat(timespec='seconds')}",
        "",
        "## Summary",
        "",
        f"- Total cases: {stats['total_cases']}"
        f" (open {stats['open_cases']}, resolved"
        f" {stats['resolved_cases']}, closed {stats['closed_cases']})",
        "- Open by severity: " + ", ".join(
            f"{s} {n}" for s, n in stats["by_severity_open"].items()),
        "- By status: " + ", ".join(
            f"{s} {n}" for s, n in stats["by_status"].items()),
        f"- MTTR (mean time to resolve): "
        f"{stats['mttr_hours'] if stats['mttr_hours'] is not None else 'n/a'}"
        f"{' hours' if stats['mttr_hours'] is not None else ''}",
        f"- Tasks: {stats['done_tasks']}/{stats['total_tasks']} done,"
        f" {stats['overdue_tasks']} overdue",
        f"- SLA breaches: {stats['sla_breaches']}",
        f"- Evidence items: {stats['evidence_count']}"
        f" ({stats['evidence_missing_hash']} without a hash)",
        "",
        "## SLA targets",
        "",
        "| Severity | Response | Resolution |",
        "|---|---|---|",
    ]
    for severity in casemod.SEVERITIES:
        t = targets[severity]
        lines.append(f"| {severity} | {t['response_hours']}h |"
                     f" {t['resolution_hours']}h |")
    lines += ["", "## Cases", "",
              "| Code | Title | Severity | Status | Owner | Created |"
              " SLA |",
              "|---|---|---|---|---|---|---|"]
    for case in casemod.list_cases(conn):
        breached = sla.is_breached(conn, case, now)
        lines.append(
            f"| {case['code']} | {_md_escape(case['title'])} |"
            f" {case['severity']} | {case['status']} |"
            f" {_md_escape(case['owner'])} | {case['created_at'][:10]} |"
            f" {'BREACHED' if breached else 'ok'} |")
    lines += ["", "## Overdue tasks", ""]
    if stats["overdue_task_list"]:
        for t in stats["overdue_task_list"]:
            lines.append(f"- [{t['case_code']}] {_md_escape(t['title'])}"
                         f" — {t['assignee'] or 'unassigned'},"
                         f" due {t['due_date']}")
    else:
        lines.append("- None.")
    lines += ["", "---", "BY: KADIM Mohamed", ""]
    return "\n".join(lines)


def case_markdown(conn, case_id, now=None):
    case = casemod.get_case(conn, case_id)
    if not case:
        raise ValueError("case not found")
    assets = casemod.list_assets(conn, case_id)
    lines = [
        f"# {case['code']} — {case['title']}",
        "",
        f"- Severity: {case['severity']}",
        f"- Status: {case['status']}",
        f"- Owner: {case['owner'] or '(none)'}",
        f"- Source: {case['source'] or '(none)'}",
        f"- Created: {case['created_at']}",
        f"- Resolved: {case['resolved_at'] or 'not yet'}",
        f"- SLA deadline: "
        f"{sla.resolution_deadline(conn, case).isoformat(timespec='seconds')}"
        f" ({'BREACHED' if sla.is_breached(conn, case, now) else 'within SLA'})",
        f"- Affected assets: {', '.join(assets) or '(none recorded)'}",
        "",
        "## Description",
        "",
        case["description"] or "(no description)",
        "",
        "## Timeline",
        "",
    ]
    for event in timeline.list_events(conn, case_id):
        lines.append(f"- {event['created_at']} [{event['event_type']}]"
                     f" {event['actor']}: {event['message']}")
    lines += ["", "## Evidence", ""]
    items = ev.list_evidence(conn, case_id)
    if items:
        for item in items:
            lines.append(
                f"- {item['name']} ({item['evidence_type']})"
                f" sha256={item['sha256'] or 'MISSING'}"
                f" collected by {item['collected_by']}"
                f" at {item['collected_at']}, kept at"
                f" {item['location'] or '(not recorded)'}")
            if item["custody_notes"]:
                for note in item["custody_notes"].splitlines():
                    lines.append(f"  - custody: {note}")
    else:
        lines.append("- None recorded.")
    lines += ["", "## Response tasks", ""]
    case_tasks = taskmod.list_tasks(conn, case_id=case_id)
    if case_tasks:
        for t in case_tasks:
            overdue = " OVERDUE" if taskmod.is_overdue(
                t, (now.isoformat() if hasattr(now, "isoformat") else now or date.today().isoformat())[:10]) else ""
            lines.append(f"- [{t['status']}] {t['title']}"
                         f" — {t['assignee'] or 'unassigned'},"
                         f" due {t['due_date'] or 'no date'}{overdue}")
    else:
        lines.append("- None.")
    lines += ["", "---", "BY: KADIM Mohamed", ""]
    return "\n".join(lines)


def cases_csv(conn, now=None):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["code", "title", "severity", "status", "owner",
                     "source", "assets", "created_at", "resolved_at",
                     "sla_breached"])
    for case in casemod.list_cases(conn):
        writer.writerow([
            case["code"], case["title"], case["severity"],
            case["status"], case["owner"], case["source"],
            "; ".join(case["assets"]), case["created_at"],
            case["resolved_at"] or "",
            "yes" if sla.is_breached(conn, case, now) else "no"])
    return out.getvalue()


def tasks_csv(conn, today=None):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["case_code", "title", "assignee", "priority",
                     "status", "due_date", "overdue", "completed_at"])
    for t in taskmod.list_tasks(conn):
        writer.writerow([
            t["case_code"], t["title"], t["assignee"], t["priority"],
            t["status"], t["due_date"],
            "yes" if taskmod.is_overdue(t, today) else "no",
            t["completed_at"] or ""])
    return out.getvalue()


def evidence_csv(conn):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["case_code", "name", "type", "sha256",
                     "collected_by", "collected_at", "location",
                     "custody_notes"])
    for item in ev.list_evidence(conn):
        writer.writerow([
            item["case_code"], item["name"], item["evidence_type"],
            item["sha256"], item["collected_by"], item["collected_at"],
            item["location"], item["custody_notes"]])
    return out.getvalue()
