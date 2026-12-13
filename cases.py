"""Incident cases: CRUD, lifecycle, assets, search/filter."""
from datetime import datetime, timezone

SEVERITIES = ["critical", "high", "medium", "low"]
STATUSES = ["new", "triaged", "investigating", "contained",
            "resolved", "closed"]
OPEN_STATUSES = ["new", "triaged", "investigating", "contained"]
SOURCES = ["user report", "monitoring alert", "email", "phone",
           "vendor notice", "audit", "other"]

# Legal status transitions: forward through the lifecycle, plus a
# reopen path back to investigating from resolved/closed.
TRANSITIONS = {
    "new": ["triaged"],
    "triaged": ["investigating"],
    "investigating": ["contained"],
    "contained": ["resolved"],
    "resolved": ["closed", "investigating"],
    "closed": ["investigating"],
}


def now_iso(now=None):
    if now is not None:
        return now if isinstance(now, str) else now.isoformat(timespec="seconds")
    return datetime.now(timezone.utc).replace(
        tzinfo=None).isoformat(timespec="seconds")


def _next_code(conn, created_at):
    year = created_at[:4]
    row = conn.execute(
        "SELECT COUNT(*) AS n FROM cases WHERE code LIKE ?",
        (f"INC-{year}-%",)).fetchone()
    return f"INC-{year}-{row['n'] + 1:03d}"


def add_event(conn, case_id, message, actor="", event_type="note",
              created_at=None):
    conn.execute(
        "INSERT INTO timeline_events"
        " (case_id, event_type, actor, message, created_at)"
        " VALUES (?, ?, ?, ?, ?)",
        (case_id, event_type, actor, message, now_iso(created_at)))


def create_case(conn, title, severity="medium", owner="", source="",
                description="", assets=None, created_at=None, actor=""):
    title = (title or "").strip()
    if not title:
        raise ValueError("title is required")
    if severity not in SEVERITIES:
        raise ValueError(f"severity must be one of {SEVERITIES}")
    created = now_iso(created_at)
    code = _next_code(conn, created)
    cur = conn.execute(
        "INSERT INTO cases (code, title, description, severity, status,"
        " owner, source, created_at, updated_at)"
        " VALUES (?, ?, ?, ?, 'new', ?, ?, ?, ?)",
        (code, title, description, severity, owner, source,
         created, created))
    case_id = cur.lastrowid
    for asset in assets or []:
        asset = asset.strip()
        if asset:
            conn.execute(
                "INSERT OR IGNORE INTO case_assets (case_id, asset)"
                " VALUES (?, ?)", (case_id, asset))
    add_event(conn, case_id, f"Case {code} created ({severity}).",
              actor=actor or owner, event_type="created",
              created_at=created)
    conn.commit()
    return get_case(conn, case_id)


def get_case(conn, case_id):
    row = conn.execute("SELECT * FROM cases WHERE id = ?",
                       (case_id,)).fetchone()
    return dict(row) if row else None


def get_case_by_code(conn, code):
    row = conn.execute("SELECT * FROM cases WHERE code = ?",
                       (code,)).fetchone()
    return dict(row) if row else None


def list_assets(conn, case_id):
    rows = conn.execute(
        "SELECT asset FROM case_assets WHERE case_id = ? ORDER BY asset",
        (case_id,)).fetchall()
    return [r["asset"] for r in rows]


def add_asset(conn, case_id, asset):
    asset = (asset or "").strip()
    if not asset:
        raise ValueError("asset is required")
    if not get_case(conn, case_id):
        raise ValueError("case not found")
    conn.execute(
        "INSERT OR IGNORE INTO case_assets (case_id, asset) VALUES (?, ?)",
        (case_id, asset))
    conn.commit()
    return list_assets(conn, case_id)


def list_cases(conn, status=None, severity=None, owner=None, search=None):
    sql = "SELECT * FROM cases WHERE 1=1"
    params = []
    if status:
        sql += " AND status = ?"
        params.append(status)
    if severity:
        sql += " AND severity = ?"
        params.append(severity)
    if owner:
        sql += " AND owner = ?"
        params.append(owner)
    if search:
        sql += (" AND (title LIKE ? OR description LIKE ? OR code LIKE ?"
                " OR owner LIKE ? OR source LIKE ?"
                " OR id IN (SELECT case_id FROM case_assets"
                "           WHERE asset LIKE ?))")
        like = f"%{search}%"
        params.extend([like] * 6)
    sql += (" ORDER BY CASE severity WHEN 'critical' THEN 0"
            " WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,"
            " created_at DESC")
    rows = conn.execute(sql, params).fetchall()
    result = []
    for row in rows:
        case = dict(row)
        case["assets"] = list_assets(conn, case["id"])
        result.append(case)
    return result


def set_status(conn, case_id, new_status, actor="", at=None):
    case = get_case(conn, case_id)
    if not case:
        raise ValueError("case not found")
    if new_status not in STATUSES:
        raise ValueError(f"status must be one of {STATUSES}")
    allowed = TRANSITIONS[case["status"]]
    if new_status not in allowed:
        raise ValueError(
            f"cannot move {case['status']} -> {new_status}; "
            f"allowed: {', '.join(allowed)}")
    when = now_iso(at)
    resolved_at = case["resolved_at"]
    closed_at = case["closed_at"]
    if new_status == "resolved":
        resolved_at = when
    elif new_status == "closed":
        closed_at = when
    elif new_status == "investigating" and case["status"] in (
            "resolved", "closed"):
        resolved_at = None
        closed_at = None
    conn.execute(
        "UPDATE cases SET status = ?, updated_at = ?, resolved_at = ?,"
        " closed_at = ? WHERE id = ?",
        (new_status, when, resolved_at, closed_at, case_id))
    add_event(conn, case_id,
              f"Status {case['status']} -> {new_status}.",
              actor=actor, event_type="status", created_at=when)
    conn.commit()
    return get_case(conn, case_id)


def assign_owner(conn, case_id, owner, actor="", at=None):
    case = get_case(conn, case_id)
    if not case:
        raise ValueError("case not found")
    when = now_iso(at)
    conn.execute("UPDATE cases SET owner = ?, updated_at = ? WHERE id = ?",
                 (owner, when, case_id))
    add_event(conn, case_id, f"Owner set to {owner or '(none)'}.",
              actor=actor, event_type="assignment", created_at=when)
    conn.commit()
    return get_case(conn, case_id)
