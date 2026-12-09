"""routes/intel.py - FR2 Vulnerability analysis & enrichment (NVD, FIRST EPSS, CISA KEV)."""
from flask import Blueprint, current_app, flash, jsonify, redirect, render_template, request, url_for

from core import analytics, jobs
from core.database import get_db, get_setting
from core.enrichment import enrich_nvd, refresh_epss, sync_kev
from core.security import audit, login_required, role_required

bp = Blueprint("intel", __name__, url_prefix="/intel")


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
    feeds = {k: get_setting(k, "") for k in ("kev_last_sync", "kev_source", "kev_catalog_size", "nvd_last_sync",
                                             "epss_last_sync", "epss_source")}
    return render_template("intel/index.html", kev_rows=kev_rows, top_epss=top_epss, cwe=cwe, pending=pending,
                           feeds=feeds, cov=analytics.intel_coverage(conn),
                           job={name: jobs.status(conn, name) for name in ("kev", "epss", "nvd")},
                           has_key=bool(current_app.config.get("NVD_API_KEY")))


def _start(name, work, describe, label):
    online = request.form.get("offline") != "1"
    app = current_app._get_current_object()
    if jobs.start(app, name, lambda conn: work(conn, app.config, online), describe):
        audit(f"{name.upper()}_SYNC", f"started ({'live' if online else 'offline snapshot'})")
        flash(f"{label} refresh started in the background. The page shows the result when it finishes; "
              "you can keep working meanwhile.", "info")
    else:
        flash(f"A {label} refresh is already running.", "warning")
    return redirect(url_for("intel.index"))


def _kev_message(stats):
    if stats["source"] == "unavailable":
        return "The KEV catalogue could not be loaded (no internet and no snapshot)."
    return (f"Loaded from {stats['source']}: {stats['catalog_size']:,} known-exploited CVEs, {stats['matched']} in "
            f"your catalogue ({stats['new']} newly flagged), {stats['rescored']:,} findings rescored.")


def _epss_message(stats):
    return (f"{stats['source']}: {stats['scored']} of {stats['checked']} CVEs scored, {stats['changed']} changed, "
            f"{stats['rescored']:,} findings rescored.")


def _nvd_message(stats):
    note = " NVD was unreachable, so the offline snapshot was used." if stats["online_failed"] else ""
    return (f"{stats['checked']} CVEs checked, {stats['live']} from the live API, {stats['offline']} from the "
            f"snapshot, {stats['not_found']} not found.{note}")


@bp.route("/sync-kev", methods=["POST"])
@role_required("analyst")
def kev():
    return _start("kev", sync_kev, _kev_message, "CISA KEV")


@bp.route("/sync-epss", methods=["POST"])
@role_required("analyst")
def epss():
    return _start("epss", refresh_epss, _epss_message, "EPSS")


@bp.route("/sync-nvd", methods=["POST"])
@role_required("analyst")
def nvd():
    limit = min(200, request.form.get("limit", 20, type=int))
    return _start("nvd", lambda conn, config, online: enrich_nvd(conn, config, online=online, limit=limit),
                  _nvd_message, "NVD")


@bp.route("/status")
@login_required
def job_status():
    """Small JSON poll used by the Threat Intelligence page while a refresh runs."""
    conn = get_db()
    return jsonify({name: jobs.status(conn, name) for name in ("kev", "epss", "nvd")})
