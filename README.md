# Security Incident Case Manager v1

![Preview](docs/preview.svg)

**Every incident, its timeline, its evidence and its response tasks —
in one place, with SLA deadlines watching the clock.**

A defensive case-management platform for a small business or a solo
IT/security person: open an incident case, move it through its
lifecycle, record a timeline of what happened, log evidence with
hashes and chain of custody, assign response tasks with due dates,
and see at a glance what is open, what is overdue and what breached
its SLA. Dashboard with metrics (open by severity/status, MTTR,
overdue tasks, SLA breaches), search/filter, Markdown and CSV
reports.

> ⚠️ **Legal warning — read this first.**
> This is a defensive record-keeping tool for **your own
> organisation**. Only manage incidents, evidence records and data
> that belong to your own company or that you have written permission
> to administer. Never enter real personal data of other people
> without a lawful basis, and handle real evidence according to your
> local laws and your organisation's procedures. All demo data is
> invented for a fictional company and labelled DEMO. This tool
> contains no exploit code and no attack features of any kind — it
> never touches another system.

## What it does

- **Incident cases** — title, description, severity
  (`critical / high / medium / low`), owner, source (user report,
  monitoring alert, email, …) and affected assets. Lifecycle:
  `new → triaged → investigating → contained → resolved → closed`
  (illegal jumps are refused; resolved/closed cases can reopen to
  `investigating`). Every case gets a code like `INC-2026-001`.
- **Timeline** — every creation, status change, task, evidence item
  and custody transfer is recorded automatically; add your own
  notes. A global History page shows the latest events.
- **Evidence & chain of custody** — name, type, SHA-256 hash
  (validated: 64 hex chars), collected-by, where it is kept, and
  custody notes. Transfer custody to another person and the transfer
  is appended to the record and the timeline. Evidence without a
  hash is flagged.
- **Response tasks** — assignee, priority, due date, status
  (`pending → in_progress → done / cancelled`). Overdue tasks are
  flagged on the dashboard, the Tasks page and in reports.
- **SLA targets by severity** — critical 1h response / 24h
  resolution, high 4h / 72h, medium 24h / 168h, low 72h / 336h
  (stored in the database, editable). A case breaches when it is
  still open past its resolution deadline or was resolved after it;
  cases due within 24h are listed as "at risk".
- **Metrics dashboard** — open/total cases, open by severity, cases
  by status, MTTR (mean time to resolve, hours), SLA breaches,
  at-risk cases, overdue tasks, evidence count, recent activity.
- **Search & filter** — by status, severity, or free text across
  title, description, code, owner, source and affected assets.
- **Reports** — full Markdown incident report, per-case Markdown
  report (timeline, evidence, custody, tasks), and CSV exports of
  cases, tasks and evidence — from the Reports page or the CLI.

## Demo data

The demo company is **Atlas IT Services, Agadir** (fictional):
8 invented incidents across every severity and status (a ransomware
note on a file server, a phishing invoice, a lost laptop, a
suspicious USB stick, VPN login attacks, a stale ex-employee
account, a website defacement attempt, a haunted printer), with
timeline events, 7 evidence items (1 missing its hash), 8 response
tasks (2 overdue, 2 done) and 2 SLA breaches, so every dashboard
number is alive immediately. Load it from the Dashboard button or:

```bash
python cli.py init --demo
```

## Run it

```bash
cd security-incident-case-manager
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
# Open http://127.0.0.1:3131
```

Pages: **Dashboard** (metrics, breaches, overdue, recent activity) ·
**Cases** (search/filter, add, detail with timeline, evidence,
tasks) · **Tasks** (all response tasks, filter, complete) ·
**History** (latest timeline events) · **Reports** (Markdown + CSV
downloads, SLA targets).

The database file is `sicm.db` (override with the `SICM_DB`
environment variable).

## CLI

```bash
python cli.py init --demo
python cli.py list --status investigating
python cli.py list --severity critical --search vpn
python cli.py add "Suspicious login on mail server" --severity high --owner "Sara" --source "monitoring alert" --assets "mail-server-01"
python cli.py show INC-2026-001
python cli.py set-status INC-2026-001 triaged --by "Sara"
python cli.py add-event INC-2026-001 "Server isolated" --by "Sara"
python cli.py add-evidence INC-2026-001 "auth.log export" --type "log export" --sha256 <64-hex> --by "Sara" --location "Evidence safe"
python cli.py add-task INC-2026-001 "Reset passwords" --assignee "Sara" --due 2026-12-20 --priority high
python cli.py tasks --overdue
python cli.py complete-task 1
python cli.py stats
python cli.py report --output incident-report.md
python cli.py case-report INC-2026-001 --output case.md
python cli.py export-csv cases --output cases.csv
```

## Files

| File | What it does |
|---|---|
| `app.py` | Flask web UI (dashboard, cases, tasks, history, reports) — port 3131 |
| `cli.py` | Command-line interface |
| `db.py` | SQLite store: cases, case_assets, timeline_events, evidence, tasks, sla_targets (`sicm.db`) |
| `cases.py` | Case CRUD, lifecycle transitions, assets, search/filter |
| `timeline.py` | Timeline notes, per-case and global history |
| `evidence.py` | Evidence records, SHA-256 validation, chain of custody |
| `tasks.py` | Response tasks, due dates, overdue detection |
| `sla.py` | SLA targets by severity, deadlines, breach + at-risk detection |
| `reports.py` | Dashboard metrics (incl. MTTR), Markdown + CSV export |
| `demo_data.py` | Demo data — Atlas IT Services, Agadir (8 DEMO incidents) |
| `templates/`, `static/` | Web UI |
| `tests/test_sicm.py` | Unit + CLI + Flask tests (pytest) |

## Test it

```bash
pip install -r requirements-dev.txt
pytest -q
```

## License

MIT — see `LICENSE`.

BY: KADIM Mohamed
