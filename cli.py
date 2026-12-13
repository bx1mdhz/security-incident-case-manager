#!/usr/bin/env python3
"""Command-line interface for the Security Incident Case Manager.

Examples:
    python cli.py init --demo
    python cli.py list --status investigating
    python cli.py add "Suspicious login" --severity high --owner Sara
    python cli.py show INC-2026-001
    python cli.py set-status INC-2026-001 triaged --by Sara
    python cli.py stats
    python cli.py report --output incident-report.md
"""
import argparse
import sys
from datetime import date

import cases as casemod
import db as dbmod
import demo_data
import evidence as ev
import reports as rep
import sla
import tasks as taskmod
import timeline


def _case_or_exit(conn, code):
    case = casemod.get_case_by_code(conn, code)
    if not case:
        print(f"Case not found: {code}", file=sys.stderr)
        raise SystemExit(1)
    return case


def main(argv=None, db_path=None):
    parser = argparse.ArgumentParser(
        description="Security Incident Case Manager (defensive only)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init", help="create the database")
    p.add_argument("--demo", action="store_true",
                   help="load DEMO data (Atlas IT Services, Agadir)")

    p = sub.add_parser("list", help="list cases")
    p.add_argument("--status", choices=casemod.STATUSES)
    p.add_argument("--severity", choices=casemod.SEVERITIES)
    p.add_argument("--search")

    p = sub.add_parser("add", help="add a case")
    p.add_argument("title")
    p.add_argument("--severity", choices=casemod.SEVERITIES,
                   default="medium")
    p.add_argument("--owner", default="")
    p.add_argument("--source", default="")
    p.add_argument("--description", default="")
    p.add_argument("--assets", default="",
                   help="comma-separated affected assets")

    p = sub.add_parser("show", help="show one case in detail")
    p.add_argument("code")

    p = sub.add_parser("set-status", help="move a case in its lifecycle")
    p.add_argument("code")
    p.add_argument("status", choices=casemod.STATUSES)
    p.add_argument("--by", default="")

    p = sub.add_parser("add-event", help="add a timeline note")
    p.add_argument("code")
    p.add_argument("message")
    p.add_argument("--by", default="")

    p = sub.add_parser("add-evidence", help="record an evidence item")
    p.add_argument("code")
    p.add_argument("name")
    p.add_argument("--type", default="file", choices=ev.EVIDENCE_TYPES)
    p.add_argument("--sha256", default="")
    p.add_argument("--by", default="")
    p.add_argument("--location", default="")
    p.add_argument("--custody", default="")

    p = sub.add_parser("add-task", help="add a response task")
    p.add_argument("code")
    p.add_argument("title")
    p.add_argument("--assignee", default="")
    p.add_argument("--due", default="", help="YYYY-MM-DD")
    p.add_argument("--priority", choices=taskmod.PRIORITIES,
                   default="medium")

    p = sub.add_parser("tasks", help="list response tasks")
    p.add_argument("--overdue", action="store_true")
    p.add_argument("--status", choices=taskmod.TASK_STATUSES)

    p = sub.add_parser("complete-task", help="mark a task done")
    p.add_argument("task_id", type=int)

    sub.add_parser("stats", help="dashboard numbers")

    p = sub.add_parser("report", help="Markdown incident report")
    p.add_argument("--output", help="write to this file instead")

    p = sub.add_parser("case-report", help="Markdown report for one case")
    p.add_argument("code")
    p.add_argument("--output")

    p = sub.add_parser("export-csv", help="CSV export")
    p.add_argument("kind", choices=["cases", "tasks", "evidence"])
    p.add_argument("--output")

    args = parser.parse_args(argv)
    conn = dbmod.get_db(db_path)
    today = date.today().isoformat()
    try:
        if args.command == "init":
            if args.demo:
                result = demo_data.load_demo(conn)
                print("Demo data loaded: 8 DEMO cases"
                      if result["loaded"] else
                      f"Demo not loaded ({result['reason']}).")
            else:
                print("Database ready.")
        elif args.command == "list":
            found = casemod.list_cases(conn, status=args.status,
                                       severity=args.severity,
                                       search=args.search)
            for case in found:
                flag = " SLA-BREACHED" if sla.is_breached(
                    conn, case) else ""
                print(f"{case['code']} [{case['severity']}]"
                      f" [{case['status']}] {case['title']}"
                      f" (owner: {case['owner'] or '-'}){flag}")
            print(f"{len(found)} case(s).")
        elif args.command == "add":
            assets = [a.strip() for a in args.assets.split(",")
                      if a.strip()]
            case = casemod.create_case(
                conn, args.title, severity=args.severity,
                owner=args.owner, source=args.source,
                description=args.description, assets=assets)
            print(f"Created {case['code']}: {case['title']}")
        elif args.command == "show":
            case = _case_or_exit(conn, args.code)
            print(rep.case_markdown(conn, case["id"]))
        elif args.command == "set-status":
            case = _case_or_exit(conn, args.code)
            updated = casemod.set_status(conn, case["id"], args.status,
                                         actor=args.by)
            print(f"{updated['code']} is now {updated['status']}.")
        elif args.command == "add-event":
            case = _case_or_exit(conn, args.code)
            timeline.add_note(conn, case["id"], args.message,
                              actor=args.by)
            print(f"Event added to {case['code']}.")
        elif args.command == "add-evidence":
            case = _case_or_exit(conn, args.code)
            item = ev.add_evidence(
                conn, case["id"], args.name, evidence_type=args.type,
                sha256=args.sha256, collected_by=args.by,
                location=args.location, custody_notes=args.custody)
            print(f"Evidence #{item['id']} recorded for {case['code']}.")
        elif args.command == "add-task":
            case = _case_or_exit(conn, args.code)
            task = taskmod.add_task(conn, case["id"], args.title,
                                    assignee=args.assignee,
                                    due_date=args.due,
                                    priority=args.priority)
            print(f"Task #{task['id']} added to {case['code']}.")
        elif args.command == "tasks":
            found = (taskmod.overdue_tasks(conn, today)
                     if args.overdue else
                     taskmod.list_tasks(conn, status=args.status))
            for t in found:
                flag = " OVERDUE" if taskmod.is_overdue(t, today) else ""
                print(f"#{t['id']} [{t['case_code']}] [{t['status']}]"
                      f" {t['title']} (assignee:"
                      f" {t['assignee'] or '-'}, due:"
                      f" {t['due_date'] or '-'}){flag}")
            print(f"{len(found)} task(s).")
        elif args.command == "complete-task":
            task = taskmod.set_task_status(conn, args.task_id, "done")
            print(f"Task #{task['id']} done: {task['title']}")
        elif args.command == "stats":
            stats = rep.dashboard_stats(conn, today=today)
            print(f"Cases: {stats['total_cases']} total,"
                  f" {stats['open_cases']} open,"
                  f" {stats['resolved_cases']} resolved,"
                  f" {stats['closed_cases']} closed")
            print("Open by severity: " + ", ".join(
                f"{s} {n}"
                for s, n in stats["by_severity_open"].items()))
            print("By status: " + ", ".join(
                f"{s} {n}" for s, n in stats["by_status"].items()))
            print(f"MTTR: {stats['mttr_hours']} hours"
                  if stats["mttr_hours"] is not None
                  else "MTTR: n/a (nothing resolved yet)")
            print(f"Tasks: {stats['done_tasks']}/{stats['total_tasks']}"
                  f" done, {stats['overdue_tasks']} overdue")
            print(f"SLA breaches: {stats['sla_breaches']}")
            print(f"Evidence: {stats['evidence_count']} items"
                  f" ({stats['evidence_missing_hash']} without hash)")
        elif args.command in ("report", "case-report", "export-csv"):
            if args.command == "report":
                text = rep.markdown_report(conn, today=today)
            elif args.command == "case-report":
                case = _case_or_exit(conn, args.code)
                text = rep.case_markdown(conn, case["id"])
            elif args.kind == "cases":
                text = rep.cases_csv(conn)
            elif args.kind == "tasks":
                text = rep.tasks_csv(conn, today=today)
            else:
                text = rep.evidence_csv(conn)
            if args.output:
                with open(args.output, "w", encoding="utf-8") as fh:
                    fh.write(text)
                print(f"Wrote {args.output}")
            else:
                print(text)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
