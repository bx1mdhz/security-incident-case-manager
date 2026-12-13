"""Evidence items with hash + chain-of-custody notes.

Defensive record-keeping only: this module stores metadata about
evidence (name, SHA-256 hash, who collected it, where it is kept and
every custody transfer). It never collects anything from a system.
"""
import re

import cases as casemod

EVIDENCE_TYPES = ["file", "log export", "screenshot", "email",
                  "disk image", "memory capture", "photo", "other"]
_HASH_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def valid_sha256(value):
    return bool(_HASH_RE.match(value or ""))


def add_evidence(conn, case_id, name, evidence_type="file", sha256="",
                 collected_by="", collected_at=None, location="",
                 custody_notes=""):
    name = (name or "").strip()
    if not name:
        raise ValueError("evidence name is required")
    if not casemod.get_case(conn, case_id):
        raise ValueError("case not found")
    if evidence_type not in EVIDENCE_TYPES:
        raise ValueError(f"type must be one of {EVIDENCE_TYPES}")
    sha256 = (sha256 or "").strip().lower()
    if sha256 and not valid_sha256(sha256):
        raise ValueError("sha256 must be 64 hex characters (or empty)")
    when = casemod.now_iso(collected_at)
    cur = conn.execute(
        "INSERT INTO evidence (case_id, name, evidence_type, sha256,"
        " collected_by, collected_at, location, custody_notes)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (case_id, name, evidence_type, sha256, collected_by, when,
         location, custody_notes))
    casemod.add_event(
        conn, case_id,
        f"Evidence added: {name} ({evidence_type})"
        + (f" sha256={sha256[:12]}…" if sha256 else " (no hash)"),
        actor=collected_by, event_type="evidence", created_at=when)
    conn.commit()
    return get_evidence(conn, cur.lastrowid)


def get_evidence(conn, evidence_id):
    row = conn.execute("SELECT * FROM evidence WHERE id = ?",
                       (evidence_id,)).fetchone()
    return dict(row) if row else None


def list_evidence(conn, case_id=None):
    if case_id is None:
        rows = conn.execute(
            "SELECT e.*, c.code AS case_code FROM evidence e"
            " JOIN cases c ON c.id = e.case_id"
            " ORDER BY e.collected_at, e.id").fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM evidence WHERE case_id = ?"
            " ORDER BY collected_at, id", (case_id,)).fetchall()
    return [dict(r) for r in rows]


def transfer_custody(conn, evidence_id, to_person, note="", at=None,
                     actor=""):
    """Append a chain-of-custody transfer to an evidence item."""
    item = get_evidence(conn, evidence_id)
    if not item:
        raise ValueError("evidence not found")
    to_person = (to_person or "").strip()
    if not to_person:
        raise ValueError("to_person is required")
    when = casemod.now_iso(at)
    line = f"[{when}] Transferred to {to_person}"
    if note:
        line += f" — {note}"
    notes = (item["custody_notes"] + "\n" + line).strip()
    conn.execute("UPDATE evidence SET custody_notes = ? WHERE id = ?",
                 (notes, evidence_id))
    casemod.add_event(
        conn, item["case_id"],
        f"Custody transfer: {item['name']} -> {to_person}"
        + (f" ({note})" if note else ""),
        actor=actor or to_person, event_type="custody",
        created_at=when)
    conn.commit()
    return get_evidence(conn, evidence_id)


def missing_hashes(conn):
    rows = conn.execute(
        "SELECT e.*, c.code AS case_code FROM evidence e"
        " JOIN cases c ON c.id = e.case_id WHERE e.sha256 = ''"
        " ORDER BY e.collected_at").fetchall()
    return [dict(r) for r in rows]
