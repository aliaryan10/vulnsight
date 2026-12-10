"""
core/workflow.py - Remediation workflow (state machine) and reassessment.

Lifecycle of a finding:

    Open ──► In Progress ──► Fixed ──► Retest ──► Closed
      ▲          │             │          │          │
      └──────────┴─────────────┴──────────┴──────────┘   (reopen)

Rescan outcomes (see core/importer.py):
  * Fixed / Retest finding not reported      -> Verified Fixed, Closed
  * Open / In Progress finding not reported  -> stays open, flagged "Not re-detected - needs review";
                                                an analyst confirms closure or keeps it open, because
                                                scanners produce false negatives
  * remediated finding still reported        -> Still Vulnerable, reopened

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
REVIEW_FLAG = "Not re-detected"
REVIEW_LABEL = "Not re-detected – needs review"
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
    sets += ["review_flag = NULL", "review_scan_id = NULL", "review_since = NULL"]   # the analyst has acted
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


_KEEP = object()


def assign(conn, finding_id: int, assignee: str, user: str, person=_KEEP, commit: bool = True) -> None:
    """Set the remediation team (assignee) and, optionally, the named person responsible.
    A person newly given the finding is notified (unless they assigned it to themselves)."""
    row = conn.execute("SELECT f.status, f.assignee, v.title, f.priority FROM findings f "
                       "JOIN vulnerabilities v ON v.id = f.vuln_id WHERE f.id = ?", (finding_id,)).fetchone()
    if row is None:
        raise WorkflowError("Finding not found.")
    person = row["assignee"] if person is _KEEP else (person or None)
    conn.execute("UPDATE findings SET assigned_to = ?, assignee = ?, updated_at = ? WHERE id = ?",
                 (assignee or None, person, now_iso(), finding_id))
    who = f"{assignee or 'no team'}" + (f" / {person}" if person else "")
    _log(conn, finding_id, row["status"], row["status"], user, f"Assigned to {who}")
    if person and person != row["assignee"] and person != user:
        from .notifications import notify
        notify(conn, person, "assigned", f"VLN-{finding_id:06d} was assigned to you by {user}",
               f"/findings/{finding_id}", f"{row['priority']} · {row['title']}", key=f"assigned:{finding_id}:{now_iso()}")
    bump_data_version(conn)
    if commit:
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
                     "reopen_count = reopen_count + 1, last_seen = ?, updated_at = ?, review_flag = NULL, "
                     "review_scan_id = NULL, review_since = NULL WHERE id = ?",
                     (when, when, finding_id))
    else:
        new_status, after, result = "Closed", 0.0, "Verified Fixed"
        conn.execute("UPDATE findings SET status = 'Closed', closed_at = ?, "
                     "fixed_at = COALESCE(fixed_at, ?), updated_at = ?, review_flag = NULL, "
                     "review_scan_id = NULL, review_since = NULL WHERE id = ?",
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


def flag_not_redetected(conn, finding_id: int, scan_id: int, source: str, user: str, when: str) -> None:
    """An Open / In Progress finding missing from a rescan: keep it open and ask for review.

    It was never reported as fixed, so its absence may be a scanner false negative (service
    down during the scan, credentials failed, plug-in not run) rather than a fix."""
    row = conn.execute("SELECT status, review_flag FROM findings WHERE id = ?", (finding_id,)).fetchone()
    if row is None:
        return
    conn.execute("UPDATE findings SET review_flag = ?, review_scan_id = ?, review_since = ?, updated_at = ? "
                 "WHERE id = ?", (REVIEW_FLAG, scan_id, when, when, finding_id))
    _log(conn, finding_id, row["status"], row["status"], user,
         f"{REVIEW_LABEL}: not detected by {source} rescan #{scan_id}", when)


def resolve_review(conn, finding_id: int, action: str, user: str, note: str | None = None) -> str:
    """Analyst decision on a 'Not re-detected' finding: 'close' (confirm the fix) or 'keep' (keep open)."""
    row = conn.execute("SELECT status, review_flag, review_scan_id FROM findings WHERE id = ?",
                       (finding_id,)).fetchone()
    if row is None:
        raise WorkflowError("Finding not found.")
    if row["review_flag"] != REVIEW_FLAG:
        raise WorkflowError("This finding is not waiting for review.")
    if action == "close":
        evidence = (f"Not re-detected by rescan #{row['review_scan_id']}; closure confirmed by {user}"
                    + (f" - {note}" if note else ""))
        return verify_finding(conn, finding_id, still_vulnerable=False, user=user, method="Rescan",
                              evidence=evidence, scan_id=row["review_scan_id"])
    if action == "keep":
        when = now_iso()
        conn.execute("UPDATE findings SET review_flag = NULL, review_scan_id = NULL, review_since = NULL, "
                     "updated_at = ? WHERE id = ?", (when, finding_id))
        _log(conn, finding_id, row["status"], row["status"], user,
             "Review: kept open (not re-detected by rescan, treated as a scanner false negative)"
             + (f" - {note}" if note else ""), when)
        touch(conn, [finding_id])
        return row["status"]
    raise WorkflowError("Choose 'close' or 'keep'.")
