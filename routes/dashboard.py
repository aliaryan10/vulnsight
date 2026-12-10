"""routes/dashboard.py - FR6 Security dashboard and global search."""
import re

from flask import Blueprint, g, redirect, render_template, request, url_for

from core import analytics
from core import search as searchlib
from core.database import get_db
from core.database import today as db_today
from core.security import login_required

bp = Blueprint("dashboard", __name__)


@bp.route("/")
@login_required
def index():
    conn = get_db()
    asset_order = "total" if request.args.get("assets") == "total" else "p1"
    return render_template("dashboard.html", asset_order=asset_order, kpi=analytics.kpis(conn), dist=analytics.distributions(conn),
                           trend=analytics.trend(conn), sp=analytics.severity_priority(conn),
                           intel=analytics.intel_coverage(conn), top_assets=analytics.top_assets(conn, 8, asset_order),
                           top_findings=analytics.top_findings(conn, 8),
                           recent_scans=conn.execute("SELECT * FROM scans ORDER BY datetime(imported_at) DESC, id DESC LIMIT 4").fetchall(),
                           my=my_work(conn, g.user["username"]) if g.user["role"] in ("admin", "analyst") else None)


def my_work(conn, username: str) -> dict:
    """The signed-in user's own findings: how many, due soon, overdue, and the most urgent."""
    active = "f.assignee = ? AND f.status IN ('Open', 'In Progress', 'Fixed', 'Retest')"
    counts = conn.execute(f"""SELECT COUNT(*) AS total,
                                     SUM(f.exception_id IS NULL AND f.due_date >= vs_today()
                                         AND f.due_date <= date(vs_today(), '+7 day')) AS soon,
                                     SUM(f.exception_id IS NULL AND f.due_date < vs_today()) AS overdue,
                                     SUM(f.priority = 'P1') AS p1
                                FROM findings f WHERE {active}""", (username,)).fetchone()
    rows = conn.execute(f"""SELECT f.id, f.priority, f.risk_score, f.status, f.due_date, f.exception_until, v.title, a.hostname
                              FROM findings f JOIN vulnerabilities v ON v.id = f.vuln_id JOIN assets a ON a.id = f.asset_id
                             WHERE {active} ORDER BY f.exception_id IS NOT NULL, f.due_date, f.risk_score DESC LIMIT 6""",
                        (username,)).fetchall()
    from datetime import date, timedelta
    ref = date.fromisoformat(db_today(conn))
    return {"week": f"{ref.isoformat()}..{(ref + timedelta(days=7)).isoformat()}",
            "total": counts["total"] or 0, "soon": counts["soon"] or 0, "overdue": counts["overdue"] or 0,
            "p1": counts["p1"] or 0, "rows": rows}


@bp.route("/search")
@login_required
def search():
    """
    Global search across findings, assets, vulnerabilities and scans, grouped by type.

    A bare identifier jumps straight to the record:
      93 / #93 / VLN-000093 -> finding 93      AST-10001 or 10.1.2.3 -> asset
      CVE-2024-3400 / VSA-2025-00012 / SCN-1001 -> vulnerability
    Field terms (priority:P1 status:open owner:finance ...) and free text combine with AND;
    a group is searched only when it has every field used.
    """
    from routes.assets import asset_filters
    from routes.findings import SELECT as FINDING_SELECT, build_filters
    from routes.vulnerabilities import vuln_filters
    q = request.args.get("q", "").strip()
    conn = get_db()
    if not q:
        return redirect(url_for("dashboard.index"))
    query = searchlib.parse(q)
    if not query.terms and " " not in q:
        target = _jump(conn, q)
        if target:
            return redirect(target)
    groups, skipped = {}, []
    args = {"q": q}
    limit = 10
    if searchlib.applies(query, "findings"):
        where, params = build_filters(args)
        groups["findings"] = {
            "rows": conn.execute(f"{FINDING_SELECT} {where} ORDER BY f.risk_score DESC, f.id DESC LIMIT {limit}",
                                 params).fetchall(),
            "total": _capped_count(conn, f"SELECT 1 FROM findings f {where}", params)}
    if searchlib.applies(query, "assets"):
        where, params = asset_filters(args)
        groups["assets"] = {
            "rows": conn.execute(f"""SELECT id, asset_tag, hostname, ip_address, asset_type, owner_role, open_findings,
                                            risk_total FROM assets {where} ORDER BY risk_total DESC LIMIT {limit}""",
                                 params).fetchall(),
            "total": _capped_count(conn, f"SELECT 1 FROM assets {where}", params)}
    if searchlib.applies(query, "vulnerabilities"):
        where, params = vuln_filters(args)
        groups["vulnerabilities"] = {
            "rows": conn.execute(f"""SELECT id, vuln_ref, title, severity, cvss_score, in_kev, open_findings
                                       FROM vulnerabilities {where} ORDER BY open_findings DESC LIMIT {limit}""",
                                 params).fetchall(),
            "total": _capped_count(conn, f"SELECT 1 FROM vulnerabilities {where}", params)}
    if searchlib.applies(query, "scans"):
        from routes.imports import scan_filters
        where, params = scan_filters(args)
        cond = ("WHERE " + " AND ".join(where)) if where else ""
        groups["scans"] = {
            "rows": conn.execute(f"SELECT * FROM scans {cond} ORDER BY datetime(imported_at) DESC, id DESC LIMIT {limit}",
                                 params).fetchall(),
            "total": _capped_count(conn, f"SELECT 1 FROM scans {cond}", params)}
    for scope in searchlib.SCOPES:
        if scope not in groups:
            missing = sorted({n for n, _ in query.terms if n not in searchlib.SCOPES[scope]})
            skipped.append((scope, missing))
    errors, applied = list(query.errors), []
    for scope in groups:                       # value problems (e.g. criticality:huge), reported once
        sq = searchlib.parse(q)
        searchlib.conditions(sq, scope)
        errors += sq.errors
        applied += [t for t in sq.applied if t not in applied]
    query.errors, query.applied = list(dict.fromkeys(errors)), applied
    return render_template("search.html", q=q, groups=groups, skipped=skipped, sq=query, limit=limit)


CAP = 10000


def _capped_count(conn, sql, params):
    """Count up to CAP matches (a broad word can match most of 500,000 findings)."""
    return conn.execute(f"SELECT COUNT(*) FROM ({sql} LIMIT {CAP + 1})", params).fetchone()[0]


def _jump(conn, q):
    m = re.match(r"^(?:#|VLN-?)?0*(\d+)$", q, re.I)
    if m and conn.execute("SELECT 1 FROM findings WHERE id = ?", (int(m.group(1)),)).fetchone():
        return url_for("findings.detail", finding_id=int(m.group(1)))
    row = None
    if re.match(r"^AST-\d+$", q, re.I):
        row = conn.execute("SELECT id FROM assets WHERE asset_tag = ?", (q.upper(),)).fetchone()
    elif re.match(r"^\d{1,3}(\.\d{1,3}){3}$", q):
        row = conn.execute("SELECT id FROM assets WHERE ip_address = ?", (q,)).fetchone()
    if row:
        return url_for("assets.detail", asset_id=row["id"])
    if searchlib.REF_RE.match(q):
        row = conn.execute("SELECT id FROM vulnerabilities WHERE vuln_ref = ?", (q.upper(),)).fetchone()
        if row:
            return url_for("vulns.detail", vuln_id=row["id"])
    return None
