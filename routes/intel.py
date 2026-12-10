"""routes/intel.py - FR2 Vulnerability analysis & enrichment (NVD, FIRST EPSS, CISA KEV)."""
from flask import Blueprint, current_app, flash, g, jsonify, redirect, render_template, request, url_for

from core import analytics, jobs
from core.database import get_db
from core.enrichment import check_nvd_updates, enrich_nvd, feed_status, refresh_epss, sync_kev
from core.security import audit, login_required, role_required

bp = Blueprint("intel", __name__, url_prefix="/intel")

# name, title, icon, endpoint, button, what the refresh does
FEEDS = (
    ("kev", "CISA KEV", "fire", "intel.kev", "Sync KEV",
     "Known exploited vulnerabilities, with ransomware use."),
    ("epss", "FIRST EPSS", "graph-up", "intel.epss", "Refresh EPSS",
     "Probability of exploitation in the next 30 days."),
    ("nvd_updates", "NVD · catalogue changes", "arrow-clockwise", "intel.nvd_updates", "Check for updates",
     "CVSS, vectors, CWE and descriptions NVD changed since the last check."),
    ("nvd", "NVD · new CVEs", "database-check", "intel.nvd", "Enrich pending CVEs",
     "Fetches NVD data for CVEs found by scans that have none yet."),
)
JOBS = tuple(f[0] for f in FEEDS)


def feed_cards(conn):
    return [{"key": key, "title": title, "icon": icon, "endpoint": endpoint, "button": button, "about": about,
             "feed": feed_status(conn, key), "job": jobs.status(conn, key)}
            for key, title, icon, endpoint, button, about in FEEDS]


@bp.route("/")
@login_required
def index():
    conn = get_db()
    kev_rows = conn.execute(
        """SELECT v.id, v.cve_id, v.title, v.vendor, v.product, v.kev_date_added, v.kev_due_date, v.kev_ransomware,
                  v.epss, v.open_findings, v.affected_assets, v.cvss_score
             FROM vulnerabilities v WHERE v.in_kev = 1 ORDER BY v.open_findings DESC, v.kev_date_added DESC""").fetchall()
    top_epss = conn.execute(
        """SELECT id, cve_id, title, epss, epss_percentile, cvss_score, open_findings, in_kev FROM vulnerabilities
            WHERE epss IS NOT NULL AND open_findings > 0 ORDER BY epss DESC LIMIT 10""").fetchall()
    cwe = conn.execute(
        """SELECT cwe, COUNT(*) AS vulns, SUM(open_findings) AS findings FROM vulnerabilities
            WHERE cwe LIKE 'CWE-%' GROUP BY cwe ORDER BY findings DESC LIMIT 10""").fetchall()
    pending = conn.execute(
        """SELECT id, cve_id, title, intel_status, open_findings FROM vulnerabilities
            WHERE intel_status IN ('Pending', 'Not found') ORDER BY open_findings DESC LIMIT 15""").fetchall()
    return render_template("intel/index.html", kev_rows=kev_rows, top_epss=top_epss, cwe=cwe, pending=pending,
                           cards=feed_cards(conn), cov=analytics.intel_coverage(conn),
                           kev_size=conn.execute("SELECT COUNT(*) FROM kev_catalog").fetchone()[0],
                           ransomware=conn.execute("SELECT COUNT(*) FROM vulnerabilities WHERE in_kev = 1 "
                                                   "AND kev_ransomware = 'Known'").fetchone()[0],
                           has_key=bool(current_app.config.get("NVD_API_KEY")))


def _start(name, work, label):
    """Start a refresh in the background. A fetch() call gets JSON (the page then polls and
    updates the card in place); a plain form post is redirected back as before."""
    online = request.form.get("offline") != "1" and current_app.config.get("FEEDS_ONLINE", True)
    app = current_app._get_current_object()
    started = jobs.start(app, name, lambda conn: work(conn, app.config, online), lambda stats: stats["result"],
                         user=g.user["username"], label=label)
    if started:
        audit(f"{name.upper()}_SYNC", f"started ({'live' if online else 'offline snapshot'})")
        message = f"{label} refresh started{'' if online else ' from the offline snapshot'}."
    else:
        message = f"A {label} refresh is already running."
    if request.accept_mimetypes.best == "application/json":
        conn = get_db()
        return jsonify({"started": started, "message": message, "job": jobs.status(conn, name)}), (200 if started else 409)
    flash(message + (" The card shows the result when it finishes." if started else ""), "info" if started else "warning")
    return redirect(url_for("intel.index"))


@bp.route("/sync-kev", methods=["POST"])
@role_required("analyst")
def kev():
    return _start("kev", sync_kev, "CISA KEV")


@bp.route("/sync-epss", methods=["POST"])
@role_required("analyst")
def epss():
    return _start("epss", refresh_epss, "EPSS")


@bp.route("/sync-nvd", methods=["POST"])
@role_required("analyst")
def nvd():
    limit = max(1, min(200, request.form.get("limit", 20, type=int)))
    return _start("nvd", lambda conn, config, online: enrich_nvd(conn, config, online=online, limit=limit),
                  "NVD enrichment")


@bp.route("/check-nvd-updates", methods=["POST"])
@role_required("analyst")
def nvd_updates():
    return _start("nvd_updates", check_nvd_updates, "NVD update check")


@bp.route("/status")
@login_required
def job_status():
    """JSON poll used by the Threat Intelligence page while a refresh runs."""
    conn = get_db()
    return jsonify({name: jobs.status(conn, name) for name in JOBS})


@bp.route("/feeds")
@login_required
def feeds_fragment():
    """The feed cards alone, swapped into the page when a refresh finishes."""
    return render_template("intel/_feeds.html", cards=feed_cards(get_db()),
                           has_key=bool(current_app.config.get("NVD_API_KEY")))
