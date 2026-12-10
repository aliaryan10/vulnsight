"""
core/exceptions.py - Risk acceptance (exception) workflow.

Sometimes a finding cannot be fixed in time: no patch exists, the system is being retired,
or a compensating control covers the risk. The business then accepts the risk for a fixed
period instead of letting the finding sit overdue.

    request   an analyst gives the reason, any compensating control and an expiry date
              (at most MAX_DAYS ahead), and may name the approving administrator
    approve   an administrator other than the requester (segregation of duties) approves
              or rejects; while approved the finding stays visible and keeps its risk score,
              but its SLA clock is paused (it does not count as overdue)
    revoke    an administrator can end an approved exception early
    expire    on the expiry date the exception ends automatically and the finding is
              reopened, due at once, so it returns to the remediation queue

Every step is written to remediation_history and the audit log.
"""
from __future__ import annotations

from datetime import date, timedelta

from .database import bump_data_version, now_iso
from .database import today as db_today
from .workflow import _log, touch

MAX_DAYS = 365
MIN_REASON = 20
OPEN_STATES = ("Pending", "Approved")


class ExceptionError(ValueError):
    pass


def _ref(conn) -> date:
    """The reference date (database.today), so expiry matches the figures on screen."""
    return date.fromisoformat(db_today(conn))


def active_for(conn, finding_id: int):
    return conn.execute("SELECT * FROM risk_exceptions WHERE finding_id = ? AND status IN ('Pending', 'Approved') "
                        "ORDER BY id DESC LIMIT 1", (finding_id,)).fetchone()


def request(conn, finding_id: int, reason: str, expires_on: str, user: str, compensating: str = "",
            approver: str = "", today: date | None = None) -> int:
    today = today or _ref(conn)
    f = conn.execute("SELECT status FROM findings WHERE id = ?", (finding_id,)).fetchone()
    if f is None:
        raise ExceptionError("Finding not found.")
    if f["status"] == "Closed":
        raise ExceptionError("A closed finding needs no risk acceptance.")
    if active_for(conn, finding_id):
        raise ExceptionError("This finding already has a pending or approved risk acceptance.")
    reason = (reason or "").strip()
    if len(reason) < MIN_REASON:
        raise ExceptionError(f"Explain why the risk is accepted (at least {MIN_REASON} characters).")
    try:
        until = date.fromisoformat(expires_on)
    except (TypeError, ValueError):
        raise ExceptionError("Choose an expiry date.") from None
    if not today < until <= today + timedelta(days=MAX_DAYS):
        raise ExceptionError(f"The expiry date must be after today and at most {MAX_DAYS} days ahead.")
    if approver:
        row = conn.execute("SELECT role, status FROM users WHERE username = ?", (approver,)).fetchone()
        if not row or row["role"] != "admin" or row["status"] != "active":
            raise ExceptionError("The approver must be an active administrator.")
        if approver == user:
            raise ExceptionError("You cannot approve your own request; choose another administrator.")
    cur = conn.execute("""INSERT INTO risk_exceptions (finding_id, reason, compensating, requested_by, requested_at,
                                                        approver, expires_on, status)
                          VALUES (?, ?, ?, ?, ?, ?, ?, 'Pending')""",
                       (finding_id, reason, (compensating or "").strip() or None, user, now_iso(), approver or None,
                        until.isoformat()))
    _log(conn, finding_id, f["status"], f["status"], user, f"Risk acceptance requested until {until.isoformat()}")
    conn.commit()
    return cur.lastrowid


def decide(conn, exception_id: int, approve: bool, user: str, note: str = "") -> str:
    exc = conn.execute("SELECT * FROM risk_exceptions WHERE id = ?", (exception_id,)).fetchone()
    if exc is None or exc["status"] != "Pending":
        raise ExceptionError("Only a pending request can be approved or rejected.")
    if exc["requested_by"] == user:
        raise ExceptionError("You cannot decide on your own request (segregation of duties).")
    if exc["approver"] and exc["approver"] != user:
        raise ExceptionError(f"This request is waiting for {exc['approver']}.")
    f = conn.execute("SELECT status FROM findings WHERE id = ?", (exc["finding_id"],)).fetchone()
    new = "Approved" if approve else "Rejected"
    if approve and date.fromisoformat(exc["expires_on"]) <= _ref(conn):
        raise ExceptionError("The requested expiry date has passed; ask for a new request.")
    conn.execute("UPDATE risk_exceptions SET status = ?, decided_by = ?, decided_at = ?, decision_note = ? WHERE id = ?",
                 (new, user, now_iso(), (note or "").strip() or None, exception_id))
    if approve:
        conn.execute("UPDATE findings SET exception_id = ?, exception_until = ?, updated_at = ? WHERE id = ?",
                     (exception_id, exc["expires_on"], now_iso(), exc["finding_id"]))
    _log(conn, exc["finding_id"], f["status"], f["status"], user,
         f"Risk acceptance {new.lower()}" + (f" until {exc['expires_on']}" if approve else "")
         + (f": {note.strip()}" if note and note.strip() else ""))
    bump_data_version(conn)
    conn.commit()
    return new


def revoke(conn, exception_id: int, user: str, note: str = "") -> None:
    exc = conn.execute("SELECT * FROM risk_exceptions WHERE id = ?", (exception_id,)).fetchone()
    if exc is None or exc["status"] != "Approved":
        raise ExceptionError("Only an approved risk acceptance can be revoked.")
    conn.execute("UPDATE risk_exceptions SET status = 'Revoked', decided_by = ?, decided_at = ?, decision_note = ? "
                 "WHERE id = ?", (user, now_iso(), (note or "").strip() or None, exception_id))
    _end(conn, exc, user, "Risk acceptance revoked" + (f": {note.strip()}" if note and note.strip() else ""))
    bump_data_version(conn)
    conn.commit()


def _end(conn, exc, user, note, reopen=False, today=None):
    f = conn.execute("SELECT status FROM findings WHERE id = ?", (exc["finding_id"],)).fetchone()
    conn.execute("UPDATE findings SET exception_id = NULL, exception_until = NULL WHERE id = ? AND exception_id = ?",
                 (exc["finding_id"], exc["id"]))
    if reopen and f["status"] != "Closed":
        due = (today or _ref(conn)).isoformat()
        conn.execute("UPDATE findings SET status = 'Open', due_date = ?, updated_at = ? WHERE id = ?",
                     (due, now_iso(), exc["finding_id"]))
        _log(conn, exc["finding_id"], f["status"], "Open", user, note)
    else:
        _log(conn, exc["finding_id"], f["status"], f["status"], user, note)


def expire_due(conn, today: date | None = None) -> int:
    """End approved exceptions whose expiry date has passed and reopen their findings."""
    today = today or _ref(conn)
    rows = conn.execute("SELECT * FROM risk_exceptions WHERE status = 'Approved' AND expires_on <= ?",
                        (today.isoformat(),)).fetchall()
    for exc in rows:
        conn.execute("UPDATE risk_exceptions SET status = 'Expired', decided_at = COALESCE(decided_at, ?) WHERE id = ?",
                     (now_iso(), exc["id"]))
        _end(conn, exc, "system", f"Risk acceptance expired on {exc['expires_on']}: reopened and due now",
             reopen=True, today=today)
    if rows:
        touch(conn, [r["finding_id"] for r in rows])
    return len(rows)
