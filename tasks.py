"""Response tasks with assignees, due dates and overdue detection."""
from datetime import date

import cases as casemod

TASK_STATUSES = ["pending", "in_progress", "done", "cancelled"]
PRIORITIES = ["critical", "high", "medium", "low"]
OPEN_TASK_STATUSES = ["pending", "in_progress"]


def add_task(conn, case_id, title, assignee="", due_date="",
             priority="medium", at=None):
    title = (title or "").strip()
    if not title:
        raise ValueError("task title is required")
    if not casemod.get_case(conn, case_id):
        raise ValueError("case not found")
    if priority not in PRIORITIES:
        raise ValueError(f"priority must be one of {PRIORITIES}")
    if due_date:
        try:
            date.fromisoformat(due_date)
        except ValueError:
            raise ValueError("due_date must be YYYY-MM-DD")
    when = casemod.now_iso(at)
    cur = conn.execute(
        "INSERT INTO tasks (case_id, title, assignee, priority, status,"
        " due_date, created_at) VALUES (?, ?, ?, ?, 'pending', ?, ?)",
        (case_id, title, assignee, priority, due_date, when))
    casemod.add_event(conn, case_id, f"Task added: {title}"
                      + (f" (due {due_date})" if due_date else ""),
                      actor=assignee, event_type="task",
                      created_at=when)
    conn.commit()
    return get_task(conn, cur.lastrowid)


def get_task(conn, task_id):
    row = conn.execute("SELECT * FROM tasks WHERE id = ?",
                       (task_id,)).fetchone()
    return dict(row) if row else None


def list_tasks(conn, case_id=None, status=None, assignee=None):
    sql = ("SELECT t.*, c.code AS case_code, c.title AS case_title"
           " FROM tasks t JOIN cases c ON c.id = t.case_id WHERE 1=1")
    params = []
    if case_id is not None:
        sql += " AND t.case_id = ?"
        params.append(case_id)
    if status:
        sql += " AND t.status = ?"
        params.append(status)
    if assignee:
        sql += " AND t.assignee = ?"
        params.append(assignee)
    sql += " ORDER BY (t.due_date = ''), t.due_date, t.id"
    return [dict(r) for r in conn.execute(sql, params).fetchall()]


def is_overdue(task, today=None):
    today = today or date.today().isoformat()
    return (task["status"] in OPEN_TASK_STATUSES
            and bool(task["due_date"]) and task["due_date"] < today)


def overdue_tasks(conn, today=None):
    return [t for t in list_tasks(conn) if is_overdue(t, today)]


def set_task_status(conn, task_id, status, actor="", at=None):
    task = get_task(conn, task_id)
    if not task:
        raise ValueError("task not found")
    if status not in TASK_STATUSES:
        raise ValueError(f"status must be one of {TASK_STATUSES}")
    when = casemod.now_iso(at)
    completed = when if status == "done" else None
    conn.execute(
        "UPDATE tasks SET status = ?, completed_at = ? WHERE id = ?",
        (status, completed, task_id))
    casemod.add_event(conn, task["case_id"],
                      f"Task '{task['title']}' -> {status}.",
                      actor=actor or task["assignee"],
                      event_type="task", created_at=when)
    conn.commit()
    return get_task(conn, task_id)
