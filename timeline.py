"""Timeline events for incident cases (the case history)."""
import cases as casemod


def add_note(conn, case_id, message, actor="", at=None):
    message = (message or "").strip()
    if not message:
        raise ValueError("message is required")
    if not casemod.get_case(conn, case_id):
        raise ValueError("case not found")
    casemod.add_event(conn, case_id, message, actor=actor,
                      event_type="note", created_at=at)
    conn.commit()
    return list_events(conn, case_id)


def list_events(conn, case_id):
    rows = conn.execute(
        "SELECT * FROM timeline_events WHERE case_id = ?"
        " ORDER BY created_at, id", (case_id,)).fetchall()
    return [dict(r) for r in rows]


def recent_events(conn, limit=50):
    rows = conn.execute(
        "SELECT t.*, c.code AS case_code, c.title AS case_title"
        " FROM timeline_events t JOIN cases c ON c.id = t.case_id"
        " ORDER BY t.created_at DESC, t.id DESC LIMIT ?",
        (limit,)).fetchall()
    return [dict(r) for r in rows]


def count_events(conn, case_id=None):
    if case_id is None:
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM timeline_events").fetchone()
    else:
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM timeline_events WHERE case_id = ?",
            (case_id,)).fetchone()
    return row["n"]
