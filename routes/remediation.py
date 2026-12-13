"""routes/remediation.py - FR5 Remediation tracking and FR7 Verification / Reassessment."""

from flask import Blueprint, abort, flash, g, jsonify, redirect, render_template, request, url_for

from core import analytics
from core import reference as ref
from core.database import cached, get_db
from core.database import today as db_today
from core.exceptions import ExceptionError, decide as exc_decide, expire_due, request as exc_request, revoke as exc_revoke
from core.security import audit, login_required, role_required
from core.workflow import (ALLOWED_TRANSITIONS, STATUSES, WorkflowError, change_status, resolve_review,
                           verify_finding)
from routes import Sort, paginate

bp = Blueprint("remediation", __name__, url_prefix="/remediation")
BOARD_LIMIT = 25   # cards per column (highest risk first); the column header shows the full count
CARD_SORTS = {"risk": ("f.risk_score", "desc"), "due": ("f.due_date", "asc", True), "detected": ("f.first_seen", "desc")}
OVERDUE_SORTS = {"finding": ("f.id", "asc"), "team": ("f.assigned_to", "asc", True), "due": ("f.due_date", "asc", True),
                 "late": ("julianday(vs_today()) - julianday(f.due_date)", "desc"), "risk": ("f.risk_score", "desc")}
WORKLOAD_SORTS = {"team": ("team", "asc"), "open": ("open", "desc"), "p1": ("p1", "desc"),
                  "overdue": ("overdue", "desc")}
QUEUE_SORTS = {"finding": ("f.id", "asc"), "asset": ("a.hostname", "asc"), "risk": ("f.risk_score", "desc"),
               "status": ("f.status", "desc"), "waiting": ("f.fixed_at", "asc", True)}
REVIEW_SORTS = {"finding": ("f.id", "asc"), "asset": ("a.hostname", "asc"), "risk": ("f.risk_score", "desc"),
                "status": ("f.status", "asc"), "scan": ("f.review_since", "desc")}
LOG_SORTS = {"when": ("r.performed_at", "desc"), "finding": ("r.finding_id", "asc"), "method": ("r.method", "asc"),
             "result": ("r.result", "asc"), "risk": ("r.score_before", "desc"), "by": ("r.performed_by", "asc")}


def board_filters(args):
    where, params = [], []
    if args.get("priority") in ref.PRIORITY_LABELS:
        where.append("f.priority = ?")
        params.append(args["priority"])
    if args.get("team"):
        where.append("f.assigned_to = ?")
        params.append(args["team"])
    if args.get("function"):
        where.append("f.asset_id IN (SELECT id FROM assets WHERE business_function = ?)")
        params.append(args["function"])
    if args.get("kev") == "1":
        where.append("f.is_kev = 1")
    if args.get("overdue") == "1":
        where.append("f.due_date < vs_today() AND f.exception_id IS NULL")
    return where, params


@bp.route("/")
@login_required
def board():
    """Kanban board: one column per workflow status."""
    conn = get_db()
    where, params = board_filters(request.args)
    extra = (" AND " + " AND ".join(where)) if where else ""
    today = db_today(conn)                    # overdue depends on the date, so the cache key carries it
    counts = dict(cached(f"board-counts-v2:{today}:{extra}:{params}", lambda c: [list(r) for r in c.execute(
        f"SELECT status, COUNT(*) FROM findings f WHERE 1 = 1{extra} GROUP BY status", params).fetchall()], conn,
        stale_ok=False))
    card_sort = Sort(CARD_SORTS, "risk", tiebreak="f.id", prefix="c")
    overdue_sort = Sort(OVERDUE_SORTS, "risk", tiebreak="f.id", prefix="o")
    workload_sort = Sort(WORKLOAD_SORTS, "p1", tiebreak="team", prefix="w")
    columns = {}
    for status in STATUSES:
        order = "f.closed_at DESC" if status == "Closed" and not card_sort.explicit else card_sort.sql
        columns[status] = {
            "count": counts.get(status, 0),
            "items": conn.execute(
                f"""SELECT f.id, f.priority, f.risk_score, f.due_date, f.assigned_to, f.status, f.is_kev, f.exception_until,
                           v.title, v.vuln_ref, a.hostname, a.owner_role
                      FROM findings f JOIN vulnerabilities v ON v.id = f.vuln_id JOIN assets a ON a.id = f.asset_id
                     WHERE f.status = ?{extra} ORDER BY {order} LIMIT ?""",
                (status, *params, BOARD_LIMIT)).fetchall(),
        }
    overdue = conn.execute(
        f"""SELECT f.id, f.priority, f.due_date, f.assigned_to, v.title, a.hostname,
                  CAST(julianday(vs_today()) - julianday(f.due_date) AS INTEGER) AS days_late
             FROM findings f JOIN vulnerabilities v ON v.id = f.vuln_id JOIN assets a ON a.id = f.asset_id
            WHERE f.status IN ('Open', 'In Progress', 'Fixed', 'Retest') AND f.priority IN ('P1', 'P2') AND f.due_date < vs_today() AND f.exception_id IS NULL
            ORDER BY {overdue_sort.sql} LIMIT 10""").fetchall()
    workload = cached(f"board-workload:{today}", lambda c: [dict(r) for r in c.execute(
        """SELECT COALESCE(assigned_to, 'Unassigned') AS team, COUNT(*) AS open,
                  SUM(priority = 'P1') AS p1, SUM(due_date < vs_today() AND exception_id IS NULL) AS overdue
             FROM findings WHERE status IN ('Open', 'In Progress', 'Fixed', 'Retest') GROUP BY team""")], conn)
    workload.sort(key=lambda r: r["team"], reverse=workload_sort.dir == "desc")       # tie-break
    workload.sort(key=lambda r: r[workload_sort.key], reverse=workload_sort.dir == "desc")
    return render_template("remediation/board.html", columns=columns, overdue=overdue, workload=workload,
                           kpi=analytics.kpis(conn), filters=request.args, transitions=ALLOWED_TRANSITIONS,
                           teams=ref.REMEDIATION_TEAMS, functions=ref.BUSINESS_FUNCTIONS, limit=BOARD_LIMIT,
                           card_sort=card_sort, overdue_sort=overdue_sort, workload_sort=workload_sort)


@bp.route("/move", methods=["POST"])
@role_required("analyst")
def move():
    """AJAX endpoint used by drag-and-drop on the board."""
    data = request.get_json(silent=True) or {}
    try:
        change_status(get_db(), int(data.get("id", 0)), data.get("status", ""), g.user["username"],
                      "Moved on remediation board")
    except (WorkflowError, ValueError) as exc:
        return jsonify(ok=False, error=str(exc)), 400
    audit("STATUS_CHANGE", f"finding {data.get('id')} -> {data.get('status')} (board)")
    return jsonify(ok=True)


@bp.route("/reassessment")
@login_required
def reassessment():
    """Verification queue, reassessment log and before/after evidence."""
    conn = get_db()
    tab = request.args.get("tab", "queue")
    qsort = Sort(QUEUE_SORTS, "risk", tiebreak="f.id")
    lsort = Sort(LOG_SORTS, "when", tiebreak="r.id")
    rsort = Sort(REVIEW_SORTS, "risk", tiebreak="f.id")
    review, rpager = paginate(
        conn, f"""SELECT f.id, f.status, f.priority, f.risk_score, f.port, f.assigned_to, f.review_since,
                         v.title, v.vuln_ref, a.hostname, a.ip_address, s.name AS scan_name, s.source AS scan_source
                    FROM findings f JOIN vulnerabilities v ON v.id = f.vuln_id JOIN assets a ON a.id = f.asset_id
                    LEFT JOIN scans s ON s.id = f.review_scan_id
                   WHERE f.review_flag IS NOT NULL ORDER BY {rsort.sql}""",
        "SELECT COUNT(*) FROM findings WHERE review_flag IS NOT NULL", [], 15)
    queue, qpager = paginate(
        conn, f"""SELECT f.id, f.status, f.priority, f.risk_score, f.fixed_at, f.assigned_to, f.reopen_count,
                        v.title, v.vuln_ref, a.hostname, a.ip_address,
                        CAST(julianday(vs_today()) - julianday(f.fixed_at) AS INTEGER) AS waiting
                   FROM findings f JOIN vulnerabilities v ON v.id = f.vuln_id JOIN assets a ON a.id = f.asset_id
                  WHERE f.status IN ('Fixed', 'Retest') ORDER BY {qsort.sql}""",
        "SELECT COUNT(*) FROM findings WHERE status IN ('Fixed', 'Retest')", [], 15)
    result = request.args.get("result", "")
    cond = "WHERE r.result = ?" if result in ("Verified Fixed", "Still Vulnerable") else ""
    # page the 500k-row log on its own table first, then join only the rows shown
    ids, lpager = paginate(conn, f"SELECT r.id FROM reassessments r {cond} ORDER BY {lsort.sql}",
                           f"SELECT COUNT(*) FROM reassessments r {cond}", [result] if cond else [], 15)
    ids = [r[0] for r in ids]
    by_id = {r["id"]: r for r in conn.execute(
        f"""SELECT r.*, v.title, v.vuln_ref, a.hostname, s.name AS scan_name FROM reassessments r
              JOIN findings f ON f.id = r.finding_id JOIN vulnerabilities v ON v.id = f.vuln_id
              JOIN assets a ON a.id = f.asset_id LEFT JOIN scans s ON s.id = r.scan_id
             WHERE r.id IN ({",".join("?" * len(ids)) or "NULL"})""", ids)}
    log = [by_id[i] for i in ids if i in by_id]
    return render_template("remediation/reassessment.html", queue=queue, qpager=qpager, log=log, lpager=lpager,
                           stats=analytics.reassessment_stats(conn), ba=analytics.before_after(conn),
                           tab=tab, filters=request.args, qsort=qsort, lsort=lsort, rsort=rsort,
                           review=review, rpager=rpager)


@bp.route("/<int:finding_id>/verify", methods=["POST"])
@role_required("analyst")
def verify(finding_id):
    result = request.form.get("result")
    evidence = request.form.get("evidence", "").strip() or None
    conn = get_db()
    status = (conn.execute("SELECT status FROM findings WHERE id = ?", (finding_id,)).fetchone() or abort(404))[0]
    if result not in ("pass", "fail"):
        flash("Choose a verification result.", "danger")
    elif status not in ("Fixed", "Retest"):
        flash("Only findings marked Fixed or Retest can be verified.", "warning")
    else:
        new_status = verify_finding(conn, finding_id, still_vulnerable=(result == "fail"),
                                    user=g.user["username"], method="Manual", evidence=evidence)
        audit("REASSESSMENT", f"finding {finding_id}: {result}")
        flash("Fix verified: finding closed." if new_status == "Closed" else "Still vulnerable: finding reopened.",
              "success" if new_status == "Closed" else "warning")
    nxt = request.form.get("next", "")
    return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("remediation.reassessment"))


@bp.route("/<int:finding_id>/review", methods=["POST"])
@role_required("analyst")
def review(finding_id):
    """Decide on an open finding that a rescan did not re-detect: confirm closure or keep it open."""
    action = request.form.get("action")
    note = request.form.get("note", "").strip()[:300] or None
    try:
        status = resolve_review(get_db(), finding_id, action, g.user["username"], note)
    except WorkflowError as exc:
        flash(str(exc), "danger")
    else:
        audit("REVIEW", f"finding {finding_id}: {'closure confirmed' if action == 'close' else 'kept open'}")
        flash("Closure confirmed: finding verified fixed and closed." if status == "Closed"
              else "Kept open: the finding stays active.", "success")
    nxt = request.form.get("next", "")
    return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//")
                    else url_for("remediation.reassessment", tab="review"))


# ---- risk acceptance (exceptions) ------------------------------------------------------------
EXC_SORTS = {"requested": ("e.requested_at", "desc"), "expires": ("e.expires_on", "asc"),
             "finding": ("e.finding_id", "asc"), "risk": ("f.risk_score", "desc"), "by": ("e.requested_by", "asc"),
             "status": ("e.status", "asc")}
EXC_TABS = {"pending": "e.status = 'Pending'", "approved": "e.status = 'Approved'",
            "closed": "e.status IN ('Rejected', 'Expired', 'Revoked')"}


@bp.route("/exceptions")
@login_required
def exceptions():
    """Risk acceptance requests: pending decisions, accepted risk in force, and history."""
    conn = get_db()
    expire_due(conn)
    tab = request.args.get("tab", "pending") if request.args.get("tab") in EXC_TABS else "pending"
    sort = Sort(EXC_SORTS, "expires" if tab == "approved" else "requested", tiebreak="e.id")
    rows, pager = paginate(
        conn, f"""SELECT e.*, f.status AS finding_status, f.priority, f.risk_score, v.title, v.vuln_ref,
                         a.hostname, a.asset_tag
                    FROM risk_exceptions e JOIN findings f ON f.id = e.finding_id
                    JOIN vulnerabilities v ON v.id = f.vuln_id JOIN assets a ON a.id = f.asset_id
                   WHERE {EXC_TABS[tab]} ORDER BY {sort.sql}""",
        f"SELECT COUNT(*) FROM risk_exceptions e WHERE {EXC_TABS[tab]}", [], 20)
    counts = {k: conn.execute(f"SELECT COUNT(*) FROM risk_exceptions e WHERE {w}").fetchone()[0]
              for k, w in EXC_TABS.items()}
    soon = conn.execute("SELECT COUNT(*) FROM risk_exceptions WHERE status = 'Approved' AND expires_on <= date(vs_today(), '+30 day')").fetchone()[0]
    return render_template("remediation/exceptions.html", rows=rows, pager=pager, tab=tab, counts=counts, soon=soon,
                           sort=sort, filters=request.args)


@bp.route("/findings/<int:finding_id>/exception", methods=["POST"])
@role_required("analyst")
def request_exception(finding_id):
    try:
        exc_id = exc_request(get_db(), finding_id, request.form.get("reason", ""), request.form.get("expires_on", ""),
                             g.user["username"], request.form.get("compensating", ""), request.form.get("approver", ""))
    except ExceptionError as exc:
        flash(str(exc), "danger")
    else:
        audit("EXCEPTION_REQUEST", f"finding {finding_id}: exception {exc_id} until {request.form.get('expires_on')}")
        flash("Risk acceptance requested. An administrator must approve it before the SLA is paused.", "success")
    return redirect(url_for("findings.detail", finding_id=finding_id) + "#exception")


@bp.route("/exceptions/<int:exception_id>/<action>", methods=["POST"])
@role_required("admin")
def decide_exception(exception_id, action):
    conn = get_db()
    note = request.form.get("note", "")
    try:
        if action in ("approve", "reject"):
            result = exc_decide(conn, exception_id, action == "approve", g.user["username"], note)
            flash(f"Risk acceptance {result.lower()}.", "success" if result == "Approved" else "info")
        elif action == "revoke":
            exc_revoke(conn, exception_id, g.user["username"], note)
            result = "Revoked"
            flash("Risk acceptance revoked: the finding is back under its SLA.", "info")
        else:
            abort(400)
    except ExceptionError as exc:
        flash(str(exc), "danger")
    else:
        audit("EXCEPTION_" + result.upper(), f"exception {exception_id}" + (f": {note[:200]}" if note else ""))
    nxt = request.form.get("next", "")
    return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("remediation.exceptions"))
