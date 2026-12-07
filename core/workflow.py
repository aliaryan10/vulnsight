"""
core/workflow.py - Remediation workflow (state machine) and reassessment.

Lifecycle of a finding:

    Open ──► In Progress ──► Fixed ──► Retest ──► Closed
      ▲          │             │          │          │
      └──────────┴─────────────┴──────────┴──────────┘   (reopen)

Rules enforced here:
  * Only the transitions in ALLOWED_TRANSITIONS are accepted.
  * A finding can only reach "Closed" through a reassessment (manual retest or
    rescan) that verifies the fix. This gives the before-and-after evidence
    the project needs, and stops findings being closed without proof.
  * Every change is written to remediation_history (who, when, why).
"""
from __future__ import annotations

from .database import bump_data_version, now_iso

STATUSES = ["Open", "In Progress", "Fixed", "Retest", "Closed"]
ACTIVE_STATUSES = ("Open", "In Progress", "Fixed", "Retest")

ALLOWED_TRANSITIONS = {
    "Open":        ["In Progress", "Fixed"],
    "In Progress": ["Fixed", "Open"],
    "Fixed":       ["Retest", "In Progress"],
    "Retest":      ["In Progress"],      # Closed / reopen happen via verify_finding()
    "Closed":      ["Open"],             # Manual reopen (e.g. regression found)
}


class WorkflowError(ValueError):
    """Raised when a requested status change is not allowed."""


def allowed_next(status: str) -> list[str]:
    return ALLOWED_TRANSITIONS.get(status, [])


def _log(conn, finding_id, from_status, to_status, user, note, when=None):
    conn.execute(
        "INSERT INTO remediation_history (finding_id, from_status, to_status, changed_by, note, changed_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (finding_id, from_status, to_status, user, note, when or now_iso()))


def change_status(conn, finding_id: int, new_status: str, user: str,
                  note: str | None = None, when: str | None = None, commit: bool = True) -> None:
    """Move a finding to a new status, validating the transition."""
    row = conn.execute("SELECT status FROM findings WHERE id = ?", (finding_id,)).fetchone()
    if row is None:
        raise WorkflowError("Finding not found.")
    current = row["status"]
    if new_status == current:
        return
    if new_status not in allowed_next(current):
        raise WorkflowError(f"Cannot move a finding from '{current}' to '{new_status}'.")

    when = when or now_iso()
    sets, params = ["status = ?", "updated_at = ?"], [new_status, when]
    if new_status == "Fixed":
        sets.append("fixed_at = ?"); params.append(when)
    if new_status == "Open" and current == "Closed":
        sets += ["closed_at = NULL", "fixed_at = NULL", "reopen_count = reopen_count + 1"]
    conn.execute(f"UPDATE findings SET {', '.join(sets)} WHERE id = ?", (*params, finding_id))
    _log(conn, finding_id, current, new_status, user, note, when)
    if commit:
        touch(conn, [finding_id])


def touch(conn, finding_ids) -> None:
    """After workflow changes: refresh the cached asset/vulnerability counters,
    invalidate the analytics cache and commit."""
    from .risk_engine import refresh_stats
    ids = list(finding_ids)
    if ids:
        marks = ",".join("?" * len(ids))
        assets = [r[0] for r in conn.execute(f"SELECT DISTINCT asset_id FROM findings WHERE id IN ({marks})", ids)]
        vulns = [r[0] for r in conn.execute(f"SELECT DISTINCT vuln_id FROM findings WHERE id IN ({marks})", ids)]
        refresh_stats(conn, asset_ids=assets, vuln_ids=vulns)
    bump_data_version(conn)
    conn.commit()


def assign(conn, finding_id: int, assignee: str, user: str) -> None:
    conn.execute("UPDATE findings SET assigned_to = ?, updated_at = ? WHERE id = ?",
                 (assignee or None, now_iso(), finding_id))
    status = conn.execute("SELECT status FROM findings WHERE id = ?", (finding_id,)).fetchone()["status"]
    _log(conn, finding_id, status, status, user, f"Assigned to {assignee or 'nobody'}")
    bump_data_version(conn)
    conn.commit()


def verify_finding(conn, finding_id: int, still_vulnerable: bool, user: str,
                   method: str = "Manual", evidence: str | None = None,
                   scan_id: int | None = None, when: str | None = None, commit: bool = True) -> str:
    """
    Record a reassessment of a remediated finding.

    * Verified fixed   -> status Closed, residual risk 0
    * Still vulnerable -> status Open again (reopen_count + 1), risk unchanged
    Returns the new status.
    """
    row = conn.execute("SELECT status, risk_score FROM findings WHERE id = ?", (finding_id,)).fetchone()
    if row is None:
        raise WorkflowError("Finding not found.")
    when = when or now_iso()
    before = row["risk_score"]

    if still_vulnerable:
        new_status, after, result = "Open", before, "Still Vulnerable"
        conn.execute("UPDATE findings SET status = 'Open', fixed_at = NULL, closed_at = NULL, "
                     "reopen_count = reopen_count + 1, last_seen = ?, updated_at = ? WHERE id = ?",
                     (when, when, finding_id))
    else:
        new_status, after, result = "Closed", 0.0, "Verified Fixed"
        conn.execute("UPDATE findings SET status = 'Closed', closed_at = ?, "
                     "fixed_at = COALESCE(fixed_at, ?), updated_at = ? WHERE id = ?",
                     (when, when, when, finding_id))

    conn.execute(
        "INSERT INTO reassessments (finding_id, scan_id, method, result, score_before, score_after, "
        "evidence, performed_by, performed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (finding_id, scan_id, method, result, before, after, evidence, user, when))
    _log(conn, finding_id, row["status"], new_status, user,
         f"{method} reassessment: {result}" + (f" - {evidence}" if evidence else ""), when)
    if commit:
        touch(conn, [finding_id])
    return new_status
