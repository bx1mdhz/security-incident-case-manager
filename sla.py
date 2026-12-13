"""SLA targets by severity + breach detection.

Defaults (stored in the sla_targets table, editable there):
critical 1h response / 24h resolution, high 4h / 72h,
medium 24h / 168h (7 days), low 72h / 336h (14 days).
A case breaches when it is still open past its resolution deadline,
or when it was resolved after the deadline.
"""
from datetime import datetime, timedelta, timezone

import cases as casemod


def get_targets(conn):
    rows = conn.execute(
        "SELECT * FROM sla_targets").fetchall()
    return {r["severity"]: {"response_hours": r["response_hours"],
                            "resolution_hours": r["resolution_hours"]}
            for r in rows}


def set_target(conn, severity, response_hours, resolution_hours):
    if severity not in casemod.SEVERITIES:
        raise ValueError(f"severity must be one of {casemod.SEVERITIES}")
    if response_hours <= 0 or resolution_hours <= 0:
        raise ValueError("SLA hours must be positive")
    conn.execute(
        "INSERT INTO sla_targets (severity, response_hours,"
        " resolution_hours) VALUES (?, ?, ?)"
        " ON CONFLICT(severity) DO UPDATE SET"
        " response_hours = excluded.response_hours,"
        " resolution_hours = excluded.resolution_hours",
        (severity, int(response_hours), int(resolution_hours)))
    conn.commit()
    return get_targets(conn)[severity]


def _parse(value):
    return datetime.fromisoformat(value)


def resolution_deadline(conn, case):
    target = get_targets(conn)[case["severity"]]
    return _parse(case["created_at"]) + timedelta(
        hours=target["resolution_hours"])


def response_deadline(conn, case):
    target = get_targets(conn)[case["severity"]]
    return _parse(case["created_at"]) + timedelta(
        hours=target["response_hours"])


def is_breached(conn, case, now=None):
    deadline = resolution_deadline(conn, case)
    if case["resolved_at"]:
        return _parse(case["resolved_at"]) > deadline
    if case["status"] in ("resolved", "closed"):
        return False
    now_dt = _parse(now) if isinstance(now, str) else (
        now or datetime.now(timezone.utc).replace(tzinfo=None))
    return now_dt > deadline


def hours_remaining(conn, case, now=None):
    """Hours until the resolution deadline (negative = breached)."""
    if case["resolved_at"]:
        delta = resolution_deadline(conn, case) - _parse(
            case["resolved_at"])
    else:
        now_dt = _parse(now) if isinstance(now, str) else (
            now or datetime.now(timezone.utc).replace(tzinfo=None))
        delta = resolution_deadline(conn, case) - now_dt
    return round(delta.total_seconds() / 3600, 1)


def breached_cases(conn, now=None):
    return [c for c in casemod.list_cases(conn)
            if is_breached(conn, c, now)]


def at_risk_cases(conn, now=None, within_hours=24):
    """Open cases not yet breached but due within ``within_hours``."""
    result = []
    for case in casemod.list_cases(conn):
        if case["status"] not in casemod.OPEN_STATUSES:
            continue
        remaining = hours_remaining(conn, case, now)
        if 0 <= remaining <= within_hours:
            result.append(case)
    return result
