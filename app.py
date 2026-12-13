#!/usr/bin/env python3
"""Flask web UI for the Security Incident Case Manager — port 3131.

Pages: Dashboard · Cases (search/filter, detail) · Tasks · History
(timeline) · Reports (Markdown + CSV downloads).
Defensive case management only — no attack features.
"""
from datetime import date, datetime, timezone

from flask import (Flask, abort, redirect, render_template, request,
                   Response, url_for)

import cases as casemod
import db as dbmod
import demo_data
import evidence as ev
import reports as rep
import sla
import tasks as taskmod
import timeline

app = Flask(__name__)


def conn():
    return dbmod.get_db()


def today():
    return date.today().isoformat()


@app.route("/")
def dashboard():
    with conn() as c:
        stats = rep.dashboard_stats(c, today=today())
        recent = timeline.recent_events(c, limit=10)
    return render_template("dashboard.html", stats=stats, recent=recent,
                           severities=casemod.SEVERITIES,
                           statuses=casemod.STATUSES)


@app.route("/demo", methods=["POST"])
def load_demo():
    with conn() as c:
        demo_data.load_demo(c)
    return redirect(url_for("dashboard"))


# ---------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------

@app.route("/cases")
def case_list():
    status = request.args.get("status") or None
    severity = request.args.get("severity") or None
    search = request.args.get("q") or None
    with conn() as c:
        found = casemod.list_cases(c, status=status, severity=severity,
                                   search=search)
        breaches = {case["id"]: sla.is_breached(c, case)
                    for case in found}
    return render_template("cases.html", cases=found, breaches=breaches,
                           status=status, severity=severity, q=search,
                           statuses=casemod.STATUSES,
                           severities=casemod.SEVERITIES,
                           sources=casemod.SOURCES)


@app.route("/cases", methods=["POST"])
def case_create():
    assets = [a.strip() for a in
              request.form.get("assets", "").split(",") if a.strip()]
    try:
        with conn() as c:
            case = casemod.create_case(
                c, request.form.get("title", ""),
                severity=request.form.get("severity", "medium"),
                owner=request.form.get("owner", ""),
                source=request.form.get("source", ""),
                description=request.form.get("description", ""),
                assets=assets)
    except ValueError as exc:
        abort(400, str(exc))
    return redirect(url_for("case_detail", case_id=case["id"]))


@app.route("/cases/<int:case_id>")
def case_detail(case_id):
    with conn() as c:
        case = casemod.get_case(c, case_id)
        if not case:
            abort(404)
        data = {
            "case": case,
            "assets": casemod.list_assets(c, case_id),
            "events": timeline.list_events(c, case_id),
            "evidence": ev.list_evidence(c, case_id),
            "tasks": taskmod.list_tasks(c, case_id=case_id),
            "breached": sla.is_breached(c, case),
            "deadline": sla.resolution_deadline(c, case).isoformat(
                timespec="minutes"),
            "hours_remaining": sla.hours_remaining(c, case),
            "next_statuses": casemod.TRANSITIONS[case["status"]],
        }
    return render_template("case_detail.html", today=today(),
                           evidence_types=ev.EVIDENCE_TYPES,
                           priorities=taskmod.PRIORITIES, **data)


@app.route("/cases/<int:case_id>/status", methods=["POST"])
def case_status(case_id):
    try:
        with conn() as c:
            casemod.set_status(c, case_id,
                               request.form.get("status", ""),
                               actor=request.form.get("actor", ""))
    except ValueError as exc:
        abort(400, str(exc))
    return redirect(url_for("case_detail", case_id=case_id))


@app.route("/cases/<int:case_id>/owner", methods=["POST"])
def case_owner(case_id):
    try:
        with conn() as c:
            casemod.assign_owner(c, case_id,
                                 request.form.get("owner", ""))
    except ValueError as exc:
        abort(400, str(exc))
    return redirect(url_for("case_detail", case_id=case_id))


@app.route("/cases/<int:case_id>/assets", methods=["POST"])
def case_asset_add(case_id):
    try:
        with conn() as c:
            casemod.add_asset(c, case_id, request.form.get("asset", ""))
    except ValueError as exc:
        abort(400, str(exc))
    return redirect(url_for("case_detail", case_id=case_id))


@app.route("/cases/<int:case_id>/events", methods=["POST"])
def case_event_add(case_id):
    try:
        with conn() as c:
            timeline.add_note(c, case_id,
                              request.form.get("message", ""),
                              actor=request.form.get("actor", ""))
    except ValueError as exc:
        abort(400, str(exc))
    return redirect(url_for("case_detail", case_id=case_id))


@app.route("/cases/<int:case_id>/evidence", methods=["POST"])
def case_evidence_add(case_id):
    try:
        with conn() as c:
            ev.add_evidence(
                c, case_id, request.form.get("name", ""),
                evidence_type=request.form.get("evidence_type", "file"),
                sha256=request.form.get("sha256", ""),
                collected_by=request.form.get("collected_by", ""),
                location=request.form.get("location", ""),
                custody_notes=request.form.get("custody_notes", ""))
    except ValueError as exc:
        abort(400, str(exc))
    return redirect(url_for("case_detail", case_id=case_id))


@app.route("/evidence/<int:evidence_id>/transfer", methods=["POST"])
def evidence_transfer(evidence_id):
    try:
        with conn() as c:
            item = ev.transfer_custody(
                c, evidence_id, request.form.get("to_person", ""),
                note=request.form.get("note", ""))
    except ValueError as exc:
        abort(400, str(exc))
    return redirect(url_for("case_detail", case_id=item["case_id"]))


@app.route("/cases/<int:case_id>/tasks", methods=["POST"])
def case_task_add(case_id):
    try:
        with conn() as c:
            taskmod.add_task(
                c, case_id, request.form.get("title", ""),
                assignee=request.form.get("assignee", ""),
                due_date=request.form.get("due_date", ""),
                priority=request.form.get("priority", "medium"))
    except ValueError as exc:
        abort(400, str(exc))
    return redirect(url_for("case_detail", case_id=case_id))


@app.route("/cases/<int:case_id>/report.md")
def case_report(case_id):
    with conn() as c:
        case = casemod.get_case(c, case_id)
        if not case:
            abort(404)
        text = rep.case_markdown(c, case_id)
    return Response(text, mimetype="text/markdown", headers={
        "Content-Disposition":
            f"attachment; filename={case['code']}-report.md"})


# ---------------------------------------------------------------------------
# Tasks / History / Reports
# ---------------------------------------------------------------------------

@app.route("/tasks")
def task_list():
    status = request.args.get("status") or None
    with conn() as c:
        found = taskmod.list_tasks(c, status=status)
    return render_template("tasks.html", tasks=found, status=status,
                           statuses=taskmod.TASK_STATUSES,
                           today=today())


@app.route("/tasks/<int:task_id>/status", methods=["POST"])
def task_status(task_id):
    try:
        with conn() as c:
            taskmod.set_task_status(
                c, task_id, request.form.get("status", ""))
    except ValueError as exc:
        abort(400, str(exc))
    return redirect(request.referrer or url_for("task_list"))


@app.route("/history")
def history():
    with conn() as c:
        events = timeline.recent_events(c, limit=100)
    return render_template("history.html", events=events)


@app.route("/reports")
def reports_page():
    with conn() as c:
        stats = rep.dashboard_stats(c, today=today())
        targets = sla.get_targets(c)
    return render_template("reports.html", stats=stats, targets=targets,
                           severities=casemod.SEVERITIES)


def _download(text, filename, mimetype):
    return Response(text, mimetype=mimetype, headers={
        "Content-Disposition": f"attachment; filename={filename}"})


@app.route("/reports/incidents.md")
def report_markdown():
    with conn() as c:
        text = rep.markdown_report(
            c, now=datetime.now(timezone.utc).replace(tzinfo=None).isoformat(timespec="seconds"),
            today=today())
    return _download(text, "incident-report.md", "text/markdown")


@app.route("/reports/cases.csv")
def report_cases_csv():
    with conn() as c:
        text = rep.cases_csv(c)
    return _download(text, "cases.csv", "text/csv")


@app.route("/reports/tasks.csv")
def report_tasks_csv():
    with conn() as c:
        text = rep.tasks_csv(c, today=today())
    return _download(text, "tasks.csv", "text/csv")


@app.route("/reports/evidence.csv")
def report_evidence_csv():
    with conn() as c:
        text = rep.evidence_csv(c)
    return _download(text, "evidence.csv", "text/csv")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=3131)
