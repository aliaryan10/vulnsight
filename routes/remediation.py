"""routes/remediation.py - FR5 Remediation tracking and FR7 Verification / Reassessment."""
from flask import Blueprint, abort, flash, g, jsonify, redirect, render_template, request, url_for

from core import analytics
from core import reference as ref
from core.database import get_db
from core.security import audit, login_required, role_required
from core.workflow import ALLOWED_TRANSITIONS, STATUSES, WorkflowError, change_status, verify_finding
from routes import paginate

bp = Blueprint("remediation", __name__, url_prefix="/remediation")
BOARD_LIMIT = 25   # cards per column (highest risk first); the column header shows the full count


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
        where.append("f.due_date < date('now')")
    return where, params


@bp.route("/")
@login_required
def board():
    """Kanban board: one column per workflow status."""
    conn = get_db()
    where, params = board_filters(request.args)
    extra = (" AND " + " AND ".join(where)) if where else ""
    counts = dict(conn.execute(f"SELECT status, COUNT(*) FROM findings f WHERE 1 = 1{extra} GROUP BY status",
                               params).fetchall())
    columns = {}
    for status in STATUSES:
        order = "f.closed_at DESC" if status == "Closed" else "f.risk_score DESC"
        columns[status] = {
            "count": counts.get(status, 0),
            "items": conn.execute(
                f"""SELECT f.id, f.priority, f.risk_score, f.due_date, f.assigned_to, f.status, f.is_kev,
                           v.title, v.vuln_ref, a.hostname, a.owner_role
                      FROM findings f JOIN vulnerabilities v ON v.id = f.vuln_id JOIN assets a ON a.id = f.asset_id
                     WHERE f.status = ?{extra} ORDER BY {order} LIMIT ?""",
                (status, *params, BOARD_LIMIT)).fetchall(),
        }
    overdue = conn.execute(
        """SELECT f.id, f.priority, f.due_date, f.assigned_to, v.title, a.hostname,
                  CAST(julianday('now') - julianday(f.due_date) AS INTEGER) AS days_late
             FROM findings f JOIN vulnerabilities v ON v.id = f.vuln_id JOIN assets a ON a.id = f.asset_id
            WHERE f.status != 'Closed' AND f.priority IN ('P1', 'P2') AND f.due_date < date('now')
            ORDER BY f.priority, f.risk_score DESC LIMIT 10""").fetchall()
    workload = conn.execute(
        """SELECT COALESCE(assigned_to, 'Unassigned') AS team, COUNT(*) AS open,
                  SUM(priority = 'P1') AS p1, SUM(due_date < date('now')) AS overdue
             FROM findings WHERE status != 'Closed' GROUP BY team ORDER BY p1 DESC, open DESC""").fetchall()
    return render_template("remediation/board.html", columns=columns, overdue=overdue, workload=workload,
                           kpi=analytics.kpis(conn), filters=request.args, transitions=ALLOWED_TRANSITIONS,
                           teams=ref.REMEDIATION_TEAMS, functions=ref.BUSINESS_FUNCTIONS, limit=BOARD_LIMIT)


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
    queue, qpager = paginate(
        conn, """SELECT f.id, f.status, f.priority, f.risk_score, f.fixed_at, f.assigned_to, f.reopen_count,
                        v.title, v.vuln_ref, a.hostname, a.ip_address,
                        CAST(julianday('now') - julianday(f.fixed_at) AS INTEGER) AS waiting
                   FROM findings f JOIN vulnerabilities v ON v.id = f.vuln_id JOIN assets a ON a.id = f.asset_id
                  WHERE f.status IN ('Fixed', 'Retest') ORDER BY f.status DESC, f.risk_score DESC""",
        "SELECT COUNT(*) FROM findings WHERE status IN ('Fixed', 'Retest')", [], 15)
    result = request.args.get("result", "")
    cond = "WHERE r.result = ?" if result in ("Verified Fixed", "Still Vulnerable") else ""
    log, lpager = paginate(
        conn, f"""SELECT r.*, v.title, v.vuln_ref, a.hostname, s.name AS scan_name FROM reassessments r
                    JOIN findings f ON f.id = r.finding_id JOIN vulnerabilities v ON v.id = f.vuln_id
                    JOIN assets a ON a.id = f.asset_id LEFT JOIN scans s ON s.id = r.scan_id
                    {cond} ORDER BY r.performed_at DESC, r.id DESC""",
        f"SELECT COUNT(*) FROM reassessments r {cond}", [result] if cond else [], 15)
    return render_template("remediation/reassessment.html", queue=queue, qpager=qpager, log=log, lpager=lpager,
                           stats=analytics.reassessment_stats(conn), ba=analytics.before_after(conn),
                           tab=tab, filters=request.args)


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
