"""routes/intel.py - FR2 Vulnerability analysis & enrichment (NVD, FIRST EPSS, CISA KEV)."""
from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for

from core import analytics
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
                           has_key=bool(current_app.config.get("NVD_API_KEY")))


@bp.route("/sync-kev", methods=["POST"])
@role_required("analyst")
def kev():
    stats = sync_kev(get_db(), current_app.config, online=request.form.get("offline") != "1")
    audit("KEV_SYNC", str(stats))
    if stats["source"] == "unavailable":
        flash("The KEV catalogue could not be loaded (no internet and no snapshot).", "danger")
    else:
        flash(f"CISA KEV loaded from {stats['source']}: {stats['catalog_size']:,} known-exploited CVEs, "
              f"{stats['matched']} in your catalogue ({stats['new']} newly flagged). "
              f"{stats['rescored']:,} findings rescored.", "success")
    return redirect(url_for("intel.index"))


@bp.route("/sync-epss", methods=["POST"])
@role_required("analyst")
def epss():
    stats = refresh_epss(get_db(), current_app.config, online=request.form.get("offline") != "1")
    audit("EPSS_SYNC", str(stats))
    flash(f"EPSS scores from {stats['source']}: {stats['scored']} of {stats['checked']} CVEs scored, "
          f"{stats['changed']} changed, {stats['rescored']:,} findings rescored.",
          "success" if "live" in stats["source"] else "info")
    return redirect(url_for("intel.index"))


@bp.route("/sync-nvd", methods=["POST"])
@role_required("analyst")
def nvd():
    stats = enrich_nvd(get_db(), current_app.config, online=request.form.get("offline") != "1",
                       limit=min(200, request.form.get("limit", 20, type=int)))
    audit("NVD_SYNC", str(stats))
    note = " The NVD API was unreachable, so the offline snapshot was used." if stats["online_failed"] else ""
    flash(f"NVD enrichment: {stats['checked']} CVEs checked, {stats['live']} from the live API, "
          f"{stats['offline']} from the snapshot, {stats['not_found']} not found.{note}",
          "warning" if stats["online_failed"] else "success")
    return redirect(url_for("intel.index"))
