"""
core/notifications.py - The bell in the top bar.

What a user is told about:
  * a finding assigned to them (written when the assignment is made);
  * one of their findings due within DUE_SOON_DAYS, or past its SLA;
  * a risk acceptance waiting for their approval, or one of theirs about to expire;
  * a feed refresh they started has finished (or failed).

Events are stored when they happen. Reminders that depend on the date (SLA, acceptances) are
derived from the data when the bell is read, at most once a minute per user; dedupe_key keeps
each reminder to a single notification, so reading and dismissing it sticks.
"""
from __future__ import annotations

import time
from datetime import date, timedelta

from .database import now_iso
from .database import today as db_today

DUE_SOON_DAYS = 3
EXPIRY_DAYS = 7
PER_KIND = 25                 # reminders created per kind and refresh, most urgent first
ICONS = {"assigned": "person-check", "sla_due": "hourglass-split", "sla_breached": "alarm",
         "acceptance_pending": "shield-exclamation", "acceptance_expiring": "shield-x",
         "job_done": "check2-circle", "job_failed": "x-circle"}
ACTIVE = "('Open', 'In Progress', 'Fixed', 'Retest')"
_synced: dict[str, float] = {}


def notify(conn, username: str | None, kind: str, title: str, link: str | None = None,
           body: str | None = None, key: str | None = None) -> bool:
    """Store a notification (once per key). Returns True when it is new."""
    if not username:
        return False
    cur = conn.execute("INSERT OR IGNORE INTO notifications (username, kind, title, body, link, dedupe_key, created_at) "
                       "VALUES (?, ?, ?, ?, ?, ?, ?)", (username, kind, title, body, link, key, now_iso()))
    return cur.rowcount > 0


def ref(fid: int) -> str:
    return f"VLN-{int(fid):06d}"


def derive(conn, user, today: date | None = None) -> int:
    """Create the date-driven reminders for one user. Returns how many are new."""
    today = today or date.fromisoformat(db_today(conn))
    name, new = user["username"], 0
    t, soon = today.isoformat(), (today + timedelta(days=DUE_SOON_DAYS)).isoformat()
    for r in conn.execute(f"""SELECT f.id, f.due_date, f.priority, v.title FROM findings f JOIN vulnerabilities v ON v.id = f.vuln_id
                              WHERE f.assignee = ? AND f.status IN {ACTIVE} AND f.exception_id IS NULL
                                AND f.due_date >= ? AND f.due_date <= ? ORDER BY f.due_date, f.risk_score DESC LIMIT ?""",
                          (name, t, soon, PER_KIND)):
        days = (date.fromisoformat(r["due_date"]) - today).days
        when = "today" if days == 0 else "tomorrow" if days == 1 else f"in {days} days"
        new += notify(conn, name, "sla_due", f"{ref(r['id'])} is due {when}", f"/findings/{r['id']}",
                      f"{r['priority']} · {r['title']}", key=f"sla_due:{r['id']}:{r['due_date']}")
    # breached: one notification per finding that went past its SLA in the last week, plus a count
    week = (today - timedelta(days=7)).isoformat()
    for r in conn.execute(f"""SELECT f.id, f.due_date, f.priority, v.title FROM findings f JOIN vulnerabilities v ON v.id = f.vuln_id
                              WHERE f.assignee = ? AND f.status IN {ACTIVE} AND f.exception_id IS NULL
                                AND f.due_date < ? AND f.due_date >= ? ORDER BY f.due_date DESC LIMIT ?""",
                          (name, t, week, PER_KIND)):
        new += notify(conn, name, "sla_breached", f"{ref(r['id'])} breached its SLA on {r['due_date']}",
                      f"/findings/{r['id']}", f"{r['priority']} · {r['title']}", key=f"sla_breached:{r['id']}:{r['due_date']}")
    overdue = conn.execute(f"""SELECT COUNT(*) FROM findings WHERE assignee = ? AND status IN {ACTIVE}
                               AND exception_id IS NULL AND due_date < ?""", (name, t)).fetchone()[0]
    if overdue:
        new += notify(conn, name, "sla_breached", f"{overdue:,} of your findings are past their SLA",
                      f"/findings/?q=person:{name}+overdue:yes&status=active", key=f"sla_overdue_total:{t}:{overdue}")
    # risk acceptance: waiting for this approver (any admin when no approver was named)
    if user["role"] == "admin":
        for r in conn.execute("""SELECT id, finding_id, requested_by, expires_on FROM risk_exceptions
                                  WHERE status = 'Pending' AND (approver = ? OR approver IS NULL OR approver = '')
                                    AND requested_by != ? ORDER BY id DESC LIMIT ?""", (name, name, PER_KIND)):
            new += notify(conn, name, "acceptance_pending", f"Risk acceptance for {ref(r['finding_id'])} awaits your approval",
                          "/remediation/exceptions?tab=pending", f"Requested by {r['requested_by']} until {r['expires_on']}",
                          key=f"acceptance_pending:{r['id']}")
    end = (today + timedelta(days=EXPIRY_DAYS)).isoformat()
    for r in conn.execute("""SELECT id, finding_id, expires_on FROM risk_exceptions
                              WHERE status = 'Approved' AND expires_on >= ? AND expires_on <= ?
                                AND (requested_by = ? OR approver = ?) ORDER BY expires_on LIMIT ?""",
                          (t, end, name, name, PER_KIND)):
        new += notify(conn, name, "acceptance_expiring", f"Risk acceptance for {ref(r['finding_id'])} expires {r['expires_on']}",
                      f"/findings/{r['finding_id']}#exception", "Renew it or plan the fix before it lapses.",
                      key=f"acceptance_expiring:{r['id']}:{r['expires_on']}")
    conn.commit()
    return new


def refresh(conn, user, force: bool = False) -> None:
    key = user["username"]
    if force or time.monotonic() - _synced.get(key, -1e9) > 60:
        _synced[key] = time.monotonic()
        derive(conn, user)


def unread(conn, username: str) -> int:
    return conn.execute("SELECT COUNT(*) FROM notifications WHERE username = ? AND read_at IS NULL",
                        (username,)).fetchone()[0]


def recent(conn, username: str, limit: int = 12):
    return conn.execute("""SELECT * FROM notifications WHERE username = ?
                            ORDER BY read_at IS NOT NULL, id DESC LIMIT ?""", (username, limit)).fetchall()


def mark_read(conn, username: str, ids=None) -> int:
    if ids:
        marks = ",".join("?" * len(ids))
        cur = conn.execute(f"UPDATE notifications SET read_at = ? WHERE username = ? AND read_at IS NULL AND id IN ({marks})",
                           (now_iso(), username, *ids))
    else:
        cur = conn.execute("UPDATE notifications SET read_at = ? WHERE username = ? AND read_at IS NULL",
                           (now_iso(), username))
    conn.commit()
    return cur.rowcount
