"""routes/findings.py - FR4 Vulnerability management (list, search, filter, detail, update)."""
import re
from datetime import date, timedelta

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, url_for

from core import reference as ref, search
from core.cvss import explain as explain_vector
from core.database import get_db, now_iso
from core.database import today as db_today
from core.exceptions import MAX_DAYS
from core.risk_engine import COMPONENTS, RULE_TEXT, asset_factors, load_model, vuln_factors
from core.security import audit, login_required, role_required
from core.workflow import _KEEP, STATUSES, WorkflowError, allowed_next, assign, change_status, touch
from routes import Sort, export_response, page_query, paginate

bp = Blueprint("findings", __name__, url_prefix="/findings")

SORTS = {"id": ("f.id", "desc"), "vuln": ("v.vuln_ref", "asc"), "asset": ("a.hostname", "asc"),
         "cvss": ("f.cvss_score", "desc"), "risk": ("f.risk_score", "desc"), "priority": ("f.priority", "asc"),
         "status": ("f.status", "asc"), "due": ("f.due_date", "asc", True), "newest": ("f.first_seen", "desc"),
         "gaps": ("f.gaps", "desc")}


def findings_sort(args=None):
    return Sort(SORTS, "risk", tiebreak="f.id", args=args)
SEVERITY_RANGES = {"Critical": (9, 10.1), "High": (7, 9), "Medium": (4, 7), "Low": (0.01, 4), "Info": (-1, 0.01)}
ASSET_FILTERS = {"exposure": "exposure", "device_class": "device_class", "function": "business_function",
                 "environment": "environment", "owner_role": "owner_role", "privilege": "privilege_level"}
ID_RE = re.compile(r"^(?:#|VLN-?)?0*(\d+)$", re.I)
VULN_RE = search.REF_RE
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){1,3}\.?$")


def interpret_search(q: str):
    """
    Turn the search box into an exact filter where possible, so that
    searching "93" opens finding 93 instead of every row containing "93".
    Returns (sql_condition, params, kind).
    """
    q = q.strip()
    if not q:
        return None, [], None
    m = ID_RE.match(q)
    if m:
        return "f.id = ?", [int(m.group(1))], "id"
    if VULN_RE.match(q):
        return "f.vuln_id IN (SELECT id FROM vulnerabilities WHERE vuln_ref = ?)", [q.upper()], "vuln"
    if re.match(r"^AST-\d+$", q, re.I):
        return "f.asset_id IN (SELECT id FROM assets WHERE asset_tag = ?)", [q.upper()], "asset"
    if IP_RE.match(q):
        if q.count(".") == 3 and not q.endswith("."):
            return "f.asset_id IN (SELECT id FROM assets WHERE ip_address = ?)", [q], "ip"
        return "f.asset_id IN (SELECT id FROM assets WHERE ip_address LIKE ?)", [q + "%"], "ip"
    if re.match(r"^CWE-\d+$", q, re.I):
        return "f.vuln_id IN (SELECT id FROM vulnerabilities WHERE cwe = ?)", [q.upper()], "cwe"
    like = f"%{q}%"
    return ("(f.vuln_id IN (SELECT id FROM vulnerabilities WHERE title LIKE ? OR product LIKE ? OR vuln_ref LIKE ?) "
            "OR f.asset_id IN (SELECT id FROM assets WHERE hostname LIKE ? OR owner_name LIKE ?))",
            [like, like, q.upper() + "%", like, like], "text")


def build_filters(args):
    """Translate the filter bar (query string) into a safe, parameterised WHERE clause."""
    query = search.parse(args.get("q", ""), search.FINDINGS)
    where, params = search.conditions(query, "findings")        # field:value terms
    cond, p, _kind = interpret_search(query.text)                # the rest, as before
    if cond:
        where.append(cond)
        params += p
    status = args.get("status", "all")
    if status == "active":
        where.append("f.status != 'Closed'")
    elif status in STATUSES:
        where.append("f.status = ?")
        params.append(status)
    if args.get("priority") in ref.PRIORITY_LABELS:
        where.append("f.priority = ?")
        params.append(args["priority"])
    if args.get("severity") in SEVERITY_RANGES:
        lo, hi = SEVERITY_RANGES[args["severity"]]
        where.append("f.cvss_score >= ? AND f.cvss_score < ?")
        params += [lo, hi]
    asset_conds = []
    for key, col in ASSET_FILTERS.items():
        if args.get(key):
            asset_conds.append(f"{col} = ?")
            params.append(args[key])
    if asset_conds:
        where.append(f"f.asset_id IN (SELECT id FROM assets WHERE {' AND '.join(asset_conds)})")
    if args.get("source") in ("NVD", "Non-CVE", "Scanner"):
        where.append("f.vuln_id IN (SELECT id FROM vulnerabilities WHERE source = ?)")
        params.append(args["source"])
    for key, col in (("asset", "f.asset_id"), ("vuln", "f.vuln_id")):
        if args.get(key, "").isdigit():
            where.append(f"{col} = ?")
            params.append(int(args[key]))
    if args.get("assignee"):
        if args["assignee"] == "__none__":
            where.append("f.assigned_to IS NULL")
        else:
            where.append("f.assigned_to = ?")
            params.append(args["assignee"])
    if args.get("kev") == "1":
        where.append("f.is_kev = 1")
    if args.get("overdue") == "1":
        # explicit active states let SQLite use idx_f_status (status, due_date); != 'Closed' would not
        where.append("f.status IN ('Open', 'In Progress', 'Fixed', 'Retest') AND f.due_date < vs_today() AND f.exception_id IS NULL")
    if args.get("gaps") == "1":
        where.append("f.gaps > 0")
    if args.get("rules") == "1":
        where.append("f.rules IS NOT NULL")
    if args.get("exception") == "1":
        where.append("f.exception_id IS NOT NULL")
    if args.get("review") == "1":
        where.append("f.review_flag IS NOT NULL")
    return ("WHERE " + " AND ".join(where)) if where else "", params


SELECT = """SELECT f.id, f.status, f.priority, f.risk_score, f.cvss_score, f.is_kev, f.due_date, f.first_seen,
                   f.assigned_to, f.assignee, f.port, f.gaps, f.rules, f.review_flag, f.exception_until,
                   a.id AS asset_id, a.hostname, a.asset_tag, a.ip_address, a.exposure, a.owner_role, a.device_class,
                   v.id AS vuln_id, v.vuln_ref, v.title, v.source, v.cve_id
              FROM findings f JOIN assets a ON a.id = f.asset_id JOIN vulnerabilities v ON v.id = f.vuln_id"""


@bp.route("/")
@login_required
def index():
    conn = get_db()
    q = request.args.get("q", "").strip()
    # exact finding number -> open it directly
    if q and ID_RE.match(q) and request.args.get("list") != "1":
        fid = int(ID_RE.match(q).group(1))
        if conn.execute("SELECT 1 FROM findings WHERE id = ?", (fid,)).fetchone():
            return redirect(url_for("findings.detail", finding_id=fid))
    where, params = build_filters(request.args)
    sort = findings_sort()
    rows, pager = paginate(conn, f"{SELECT} {where} ORDER BY {sort.sql}",
                           f"SELECT COUNT(*) FROM findings f {where}", params, current_app.config["PAGE_SIZE"])
    sq = page_query(q, "findings")
    kind = interpret_search(sq.text)[2] if not sq.has_fields else ("fields" if not sq.text else "text")
    return render_template("findings/list.html", findings=rows, pager=pager, filters=request.args,
                           statuses=STATUSES, search_kind=kind, teams=ref.REMEDIATION_TEAMS, people=assignable_users(conn), sort=sort, sq=sq)


@bp.route("/export.<fmt>")
@login_required
def export(fmt):
    """Export the filtered list (streamed, so even 500,000 rows do not exhaust memory)."""
    where, params = build_filters(request.args)
    sql = f"""SELECT f.id, a.asset_tag, a.hostname, a.ip_address, a.asset_type, a.owner_role, a.business_function,
                     a.environment, a.exposure, v.vuln_ref, v.title, v.cwe, f.cvss_score, f.is_kev, v.epss,
                     f.risk_score, f.priority, f.c_severity, f.c_business, f.c_exposure, f.c_exploit, f.c_access,
                     f.c_controls, f.rules, f.status, f.assigned_to, f.due_date, f.first_seen, f.fixed_at, f.closed_at
                FROM findings f JOIN assets a ON a.id = f.asset_id JOIN vulnerabilities v ON v.id = f.vuln_id
                {where} ORDER BY {findings_sort().sql}"""
    cols = ["finding_id", "asset_tag", "hostname", "ip_address", "asset_type", "owner_role", "business_function",
            "environment", "exposure", "vuln_ref", "title", "cwe", "cvss_score", "in_kev", "epss", "risk_score",
            "priority", "pts_severity", "pts_business", "pts_exposure", "pts_exploit", "pts_access", "pts_controls",
            "rules", "status", "assigned_to", "due_date", "first_seen", "fixed_at", "closed_at"]
    if fmt not in ("csv", "json"):
        abort(404)
    audit("EXPORT", f"findings as {fmt} ({request.query_string.decode()[:200]})")
    return export_response(fmt, "findings", cols, sql, params)


@bp.route("/<int:finding_id>")
@login_required
def detail(finding_id):
    conn = get_db()
    f = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
    if f is None:
        abort(404)
    a = conn.execute("SELECT * FROM assets WHERE id = ?", (f["asset_id"],)).fetchone()
    v = conn.execute("SELECT * FROM vulnerabilities WHERE id = ?", (f["vuln_id"],)).fetchone()
    af, vf = asset_factors(dict(a)), vuln_factors(dict(v))
    model = load_model(conn)
    budget = model.normalised_budget()
    history = conn.execute("SELECT * FROM remediation_history WHERE finding_id = ? ORDER BY changed_at DESC, id DESC",
                           (finding_id,)).fetchall()
    reassess = conn.execute("SELECT r.*, s.name AS scan_name FROM reassessments r LEFT JOIN scans s ON s.id = r.scan_id "
                            "WHERE r.finding_id = ? ORDER BY performed_at DESC", (finding_id,)).fetchall()
    scan = conn.execute("SELECT * FROM scans WHERE id = ?", (f["scan_id"],)).fetchone() if f["scan_id"] else None
    review_scan = (conn.execute("SELECT * FROM scans WHERE id = ?", (f["review_scan_id"],)).fetchone()
                   if f["review_scan_id"] else None)
    service = conn.execute("SELECT * FROM services WHERE asset_id = ? AND port = ? AND protocol = ?",
                           (f["asset_id"], f["port"], f["protocol"] or "tcp")).fetchone() if f["port"] else None
    same_vuln = conn.execute(
        """SELECT f.id, f.status, f.risk_score, f.priority, a.hostname, a.owner_role, a.exposure
             FROM findings f JOIN assets a ON a.id = f.asset_id
            WHERE f.vuln_id = ? AND f.id != ? AND f.status != 'Closed' ORDER BY f.risk_score DESC LIMIT 6""",
        (f["vuln_id"], finding_id)).fetchall()
    explanation = [
        ("severity", f"CVSS {v['cvss_score']} ({v['severity']})", vf.severity),
        ("business", f"max(criticality {ref.CRITICALITY_LABELS[a['criticality']]}, {a['data_sensitivity']} data) "
                     f"x {a['environment']}", af.business),
        ("exposure", a["exposure"], af.exposure),
        ("exploit", vf.exploit_basis, vf.exploit),
        ("access", f"max({a['privilege_level']} privilege, {a['owner_role']})", af.access),
        ("controls", controls_text(a, f["port"]), None),
    ]
    exception = conn.execute("SELECT * FROM risk_exceptions WHERE finding_id = ? ORDER BY id DESC LIMIT 1",
                             (finding_id,)).fetchone()
    admins = [r[0] for r in conn.execute("SELECT username FROM users WHERE role = 'admin' AND status = 'active' "
                                         "AND username != ? ORDER BY username", (g.user["username"],))]
    comments = conn.execute("SELECT * FROM finding_comments WHERE finding_id = ? ORDER BY id", (finding_id,)).fetchall()
    return render_template("findings/detail.html", f=f, a=a, v=v, history=history, reassess=reassess, scan=scan, review_scan=review_scan,
                           service=service,
                           same_vuln=same_vuln, explanation=explanation, budget=budget, components=COMPONENTS,
                           rule_text=RULE_TEXT, gaps=af.gaps + vf.gaps, model=model, vector=explain_vector(v["cvss_vector"]),
                           next_statuses=allowed_next(f["status"]), teams=ref.REMEDIATION_TEAMS, people=assignable_users(conn),
                           exception=exception, admins=admins, comments=comments, max_comment=MAX_COMMENT,
                           exception_min=(date.fromisoformat(db_today(conn)) + timedelta(days=1)).isoformat(),
                           exception_max=(date.fromisoformat(db_today(conn)) + timedelta(days=MAX_DAYS)).isoformat())


def controls_text(a, port) -> str:
    parts = []
    if a["ctl_edr"] == "Verified" and a["device_class"] in ("Endpoint", "Mobile", "Server", "Cloud"):
        parts.append("EDR verified (-3)")
    if a["ctl_waf"] == "Verified" and a["exposure"] in ref.EXPOSED:
        parts.append("WAF verified (-4)" if (port or 0) in ref.WEB_PORTS else "WAF verified, not a web port (0)")
    if a["ctl_segmentation"] == "Verified" and a["exposure"] not in ref.EXPOSED:
        parts.append("Segmentation verified (-3)")
    return ", ".join(parts) or "No verified control applies"


MAX_COMMENT = 2000


@bp.route("/<int:finding_id>/comments", methods=["POST"])
@role_required("analyst")
def add_comment(finding_id):
    conn = get_db()
    if conn.execute("SELECT 1 FROM findings WHERE id = ?", (finding_id,)).fetchone() is None:
        abort(404)
    body = request.form.get("body", "").strip()
    if not body:
        flash("Write a comment first.", "warning")
    elif len(body) > MAX_COMMENT:
        flash(f"Comments are limited to {MAX_COMMENT:,} characters.", "danger")
    else:
        cur = conn.execute("INSERT INTO finding_comments (finding_id, username, body, created_at) VALUES (?, ?, ?, ?)",
                           (finding_id, g.user["username"], body, now_iso()))
        conn.commit()
        audit("COMMENT_ADD", f"finding {finding_id}: comment {cur.lastrowid}")
        flash("Comment added.", "success")
    return redirect(url_for("findings.detail", finding_id=finding_id) + "#comments")


@bp.route("/<int:finding_id>/comments/<int:comment_id>/delete", methods=["POST"])
@role_required("analyst")
def delete_comment(finding_id, comment_id):
    conn = get_db()
    c = conn.execute("SELECT * FROM finding_comments WHERE id = ? AND finding_id = ?", (comment_id, finding_id)).fetchone()
    if c is None:
        abort(404)
    if c["username"] != g.user["username"] and g.user["role"] != "admin":
        abort(403)
    conn.execute("DELETE FROM finding_comments WHERE id = ?", (comment_id,))
    conn.commit()
    audit("COMMENT_DELETE", f"finding {finding_id}: comment {comment_id} by {c['username']}")
    flash("Comment deleted.", "info")
    return redirect(url_for("findings.detail", finding_id=finding_id) + "#comments")


@bp.route("/<int:finding_id>/status", methods=["POST"])
@role_required("analyst")
def update_status(finding_id):
    new_status = request.form.get("status", "")
    note = request.form.get("note", "").strip() or None
    try:
        change_status(get_db(), finding_id, new_status, g.user["username"], note)
        audit("STATUS_CHANGE", f"finding {finding_id} -> {new_status}")
        flash(f"Status changed to {new_status}.", "success")
    except WorkflowError as exc:
        flash(str(exc), "danger")
    return redirect(safe_next() or url_for("findings.detail", finding_id=finding_id))


@bp.route("/<int:finding_id>/assign", methods=["POST"])
@role_required("analyst")
def update_assignee(finding_id):
    conn = get_db()
    assignee = request.form.get("assigned_to", "").strip()
    person = request.form.get("assignee", "").strip()
    if person and person not in assignable_users(conn):
        flash("That person cannot be assigned findings.", "danger")
        return redirect(url_for("findings.detail", finding_id=finding_id))
    assign(conn, finding_id, assignee, g.user["username"], person=person)
    audit("ASSIGN", f"finding {finding_id} -> {assignee or 'no team'}" + (f" / {person}" if person else ""))
    flash("Assignment updated" + (f": {person} has been notified." if person and person != g.user["username"] else "."),
          "success")
    return redirect(url_for("findings.detail", finding_id=finding_id))


@bp.route("/bulk", methods=["POST"])
@role_required("analyst")
def bulk():
    """Apply a status change or assignment to several selected findings at once."""
    conn = get_db()
    ids = [int(i) for i in request.form.getlist("ids") if i.isdigit()][:500]
    action = request.form.get("action")
    person = request.form.get("assignee")          # absent: keep each finding's person
    bulk_person = _KEEP if person in (None, "__keep__") else (person if person in assignable_users(conn) else None)
    ok = failed = 0
    for fid in ids:
        try:
            if action == "assign":
                assign(conn, fid, request.form.get("assigned_to", "").strip(), g.user["username"],
                       person=bulk_person, commit=False)
            else:
                change_status(conn, fid, action, g.user["username"], "Bulk update", commit=False)
            ok += 1
        except WorkflowError:
            failed += 1
    touch(conn, ids)
    audit("BULK_UPDATE", f"{action}: {ok} ok, {failed} skipped")
    flash(f"{ok} finding(s) updated" + (f", {failed} skipped (transition not allowed)." if failed else "."),
          "success" if ok else "warning")
    return redirect(safe_next() or url_for("findings.index"))


def assignable_users(conn) -> list[str]:
    """Analysts and admins can be given findings."""
    if "assignable" not in g:
        g.assignable = [r[0] for r in conn.execute("SELECT username FROM users WHERE status = 'active' "
                                                   "AND role IN ('admin', 'analyst') ORDER BY username")]
    return g.assignable


def safe_next():
    nxt = request.form.get("next", "")
    return nxt if nxt.startswith("/") and not nxt.startswith("//") else None
