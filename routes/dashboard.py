"""routes/dashboard.py - FR6 Security dashboard and global search."""
import re

from flask import Blueprint, redirect, render_template, request, url_for

from core import analytics
from core.database import get_db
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
                           recent_scans=conn.execute("SELECT * FROM scans ORDER BY datetime(imported_at) DESC, id DESC LIMIT 4").fetchall())


@bp.route("/search")
@login_required
def search():
    """
    Global search. Exact identifiers jump straight to the record:
      93 / #93 / VLN-000093 -> finding 93      AST-00042 -> asset
      CVE-2024-3400 / SYN-2025-00012 -> vulnerability   10.1.2.3 -> asset by IP
    Anything else shows matching vulnerabilities, assets and findings.
    """
    q = request.args.get("q", "").strip()
    conn = get_db()
    if not q:
        return redirect(url_for("dashboard.index"))
    m = re.match(r"^(?:#|VLN-?)?0*(\d+)$", q, re.I)
    if m and conn.execute("SELECT 1 FROM findings WHERE id = ?", (int(m.group(1)),)).fetchone():
        return redirect(url_for("findings.detail", finding_id=int(m.group(1))))
    row = None
    if re.match(r"^AST-\d+$", q, re.I):
        row = conn.execute("SELECT id FROM assets WHERE asset_tag = ?", (q.upper(),)).fetchone()
    elif re.match(r"^\d{1,3}(\.\d{1,3}){3}$", q):
        row = conn.execute("SELECT id FROM assets WHERE ip_address = ?", (q,)).fetchone()
    if row:
        return redirect(url_for("assets.detail", asset_id=row["id"]))
    if re.match(r"^(CVE-\d{4}-\d+|SYN-\d{4}-\d+|SCN-\d+)$", q, re.I):
        row = conn.execute("SELECT id FROM vulnerabilities WHERE vuln_ref = ?", (q.upper(),)).fetchone()
        if row:
            return redirect(url_for("vulns.detail", vuln_id=row["id"]))
    like = f"%{q}%"
    vulns = conn.execute("""SELECT id, vuln_ref, title, severity, cvss_score, in_kev, open_findings FROM vulnerabilities
                             WHERE vuln_ref LIKE ? OR title LIKE ? OR product LIKE ? OR cwe = ?
                             ORDER BY open_findings DESC LIMIT 10""", (q.upper() + "%", like, like, q.upper())).fetchall()
    assets = conn.execute("""SELECT id, asset_tag, hostname, ip_address, asset_type, owner_role, open_findings, risk_total
                               FROM assets WHERE hostname LIKE ? OR ip_address LIKE ? OR owner_name LIKE ?
                                  OR asset_tag LIKE ? ORDER BY risk_total DESC LIMIT 10""",
                          (like, q + "%", like, q.upper() + "%")).fetchall()
    return render_template("search.html", q=q, vulns=vulns, assets=assets)
