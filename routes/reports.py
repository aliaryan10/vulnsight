"""routes/reports.py - FR6 Reporting and FR7 evaluation (before/after, model comparison)."""
from flask import Blueprint, Response, abort, render_template, request

from core import analytics, comparison, metrics_export
from core.database import get_db
from core.risk_engine import COMPONENTS, load_model
from core.security import audit, login_required
from routes import csv_response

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


# ---- Scan comparison (Objective 7: before/after evidence for one asset) ------------------------
def _comparison_args(conn):
    """Scans, asset, chosen scans A and B, and the ids of the scans that reported the asset."""
    scan_rows = comparison.scans(conn)
    asset = comparison.find_asset(conn, request.args.get("asset", ""))
    asset_rows = comparison.asset_scans(conn, asset["id"]) if asset is not None else []
    da, db = comparison.default_pair(scan_rows, asset_rows)
    a = request.args.get("a", type=int) or da
    b = request.args.get("b", type=int) or db
    return scan_rows, asset, a, b, {s["id"]: s["findings"] for s in asset_rows}


@bp.route("/compare")
@login_required
def compare():
    conn = get_db()
    scan_rows, asset, a, b, covered = _comparison_args(conn)
    result = None
    if asset is not None and a and b:
        result = comparison.compare(conn, asset["id"], a, b)
    return render_template("reports/compare.html", scans=scan_rows, asset=asset, a=a, b=b, result=result,
                           covered=covered,
                           query=request.args.get("asset", ""), groups=comparison.GROUPS,
                           priorities=comparison.PRIORITIES, severities=comparison.SEVERITIES)


@bp.route("/compare.csv")
@login_required
def compare_csv():
    conn = get_db()
    _scans, asset, a, b, _covered = _comparison_args(conn)
    if asset is None or not (a and b):
        abort(404)
    result = comparison.compare(conn, asset["id"], a, b)
    audit("EXPORT", f"scan comparison {asset['asset_tag']} scans {a} vs {b}")
    return csv_response(f"scan-comparison-{asset['asset_tag']}.csv", comparison.CSV_HEADER,
                        comparison.csv_rows(result))


@bp.route("/metrics.<fmt>")
@login_required
def metrics(fmt):
    """Evaluation metrics as CSV or Excel (escalation, risk reduction, MTTR, SLA, fix success, before/after)."""
    if fmt not in ("csv", "xlsx"):
        abort(404)
    data = metrics_export.collect(get_db())
    audit("EXPORT", f"evaluation metrics as {fmt}")
    if fmt == "csv":
        return Response(metrics_export.to_csv(data), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=vulnsight-evaluation-metrics.csv"})
    return Response(metrics_export.to_xlsx(data),
                    mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": "attachment; filename=vulnsight-evaluation-metrics.xlsx"})
