"""SQLite store for the Security Incident Case Manager.

Tables: cases, case_assets, timeline_events, evidence, tasks,
sla_targets. The database file defaults to ``sicm.db`` next to the
project and can be overridden with the ``SICM_DB`` environment
variable (used by the tests).
"""
import os
import sqlite3

DEFAULT_DB = os.environ.get("SICM_DB", "sicm.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'medium',
    status TEXT NOT NULL DEFAULT 'new',
    owner TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    resolved_at TEXT,
    closed_at TEXT
);
CREATE TABLE IF NOT EXISTS case_assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    asset TEXT NOT NULL,
    UNIQUE(case_id, asset)
);
CREATE TABLE IF NOT EXISTS timeline_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL DEFAULT 'note',
    actor TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    evidence_type TEXT NOT NULL DEFAULT 'file',
    sha256 TEXT NOT NULL DEFAULT '',
    collected_by TEXT NOT NULL DEFAULT '',
    collected_at TEXT NOT NULL,
    location TEXT NOT NULL DEFAULT '',
    custody_notes TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    assignee TEXT NOT NULL DEFAULT '',
    priority TEXT NOT NULL DEFAULT 'medium',
    status TEXT NOT NULL DEFAULT 'pending',
    due_date TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    completed_at TEXT
);
CREATE TABLE IF NOT EXISTS sla_targets (
    severity TEXT PRIMARY KEY,
    response_hours INTEGER NOT NULL,
    resolution_hours INTEGER NOT NULL
);
"""

# severity -> (response_hours, resolution_hours)
DEFAULT_SLA = {
    "critical": (1, 24),
    "high": (4, 72),
    "medium": (24, 168),
    "low": (72, 336),
}


def get_db(path=None):
    conn = sqlite3.connect(path or DEFAULT_DB)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    init_db(conn)
    return conn


def init_db(conn):
    conn.executescript(SCHEMA)
    for severity, (resp, reso) in DEFAULT_SLA.items():
        conn.execute(
            "INSERT OR IGNORE INTO sla_targets"
            " (severity, response_hours, resolution_hours)"
            " VALUES (?, ?, ?)",
            (severity, resp, reso))
    conn.commit()
    return conn
