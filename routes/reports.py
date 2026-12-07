"""routes/reports.py - FR6 Reporting and FR7 evaluation (before/after, model comparison)."""
from flask import Blueprint, render_template

from core import analytics
from core.database import get_db
from core.risk_engine import COMPONENTS, load_model
from core.security import audit, login_required

bp = Blueprint("reports", __name__, url_prefix="/reports")


@bp.route("/")
@login_required
def index():
    conn = get_db()
    return render_template("reports/index.html", kpi=analytics.kpis(conn), ba=analytics.before_after(conn),
                           sp=analytics.severity_priority(conn), ranking=analytics.ranking_comparison(conn),
                           dist=analytics.distributions(conn), reassess=analytics.reassessment_stats(conn),
                           trend=analytics.trend(conn))


@bp.route("/executive")
@login_required
def executive():
    """Printable management summary (browser Print -> Save as PDF)."""
    conn = get_db()
    audit("REPORT", "Executive summary generated")
    return render_template("reports/executive.html", kpi=analytics.kpis(conn), ba=analytics.before_after(conn),
                           dist=analytics.distributions(conn), top_assets=analytics.top_assets(conn, 8),
                           top_findings=analytics.top_findings(conn, 10), sp=analytics.severity_priority(conn),
                           reassess=analytics.reassessment_stats(conn), intel=analytics.intel_coverage(conn),
                           model=load_model(conn), components=COMPONENTS)
