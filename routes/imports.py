"""routes/imports.py - FR1 Vulnerability data collection & integration (file import)."""
import os

from flask import (Blueprint, abort, current_app, flash, g, redirect, render_template, request,
                   send_from_directory, session, url_for)
from werkzeug.utils import secure_filename

from core import search
from core.database import get_db
from core.enrichment import enrich_nvd
from core.importer import ImportErrorInvalid, run_import
from core.security import audit, login_required, role_required
from routes import Sort, page_query, paginate

bp = Blueprint("imports", __name__, url_prefix="/import")

SCAN_SORTS = {"name": ("name", "asc"), "type": ("scan_type", "asc"), "source": ("source", "asc"),
              "imported": ("datetime(imported_at)", "desc"), "records": ("records_total", "desc"),
              "new": ("records_new", "desc"), "updated": ("records_updated", "desc"),
              "closed": ("records_closed", "desc"), "reopened": ("records_reopened", "desc"),
              "review": ("records_review", "desc")}
TEMPLATES = {   # downloadable example files (live in data/samples)
    "findings": "findings_template.csv",
    "assets": "assets_template.csv",
    "rescan": "rescan_sample.csv",
    # real scans of the isolated lab target (data/samples/real, see docs/DESIGN.md "Lab validation")
    "nmap": "real/nmap_lab.xml",
    "openvas": "real/openvas_baseline.xml",
    "openvas-rescan": "real/openvas_rescan.xml",
}


@bp.route("/")
@login_required
def index():
    sort = Sort(SCAN_SORTS, "imported")
    where, params = scan_filters(request.args)
    cond = ("WHERE " + " AND ".join(where)) if where else ""
    scans, pager = paginate(get_db(), f"SELECT * FROM scans {cond} ORDER BY {sort.sql}",
                            f"SELECT COUNT(*) FROM scans {cond}", params, 15)
    return render_template("imports/index.html", scans=scans, pager=pager, sort=sort, filters=request.args,
                           templates=TEMPLATES, result=session.pop("import_result", None),
                           sq=page_query(request.args.get("q", ""), "scans"))


def scan_filters(args):
    """Search on the scan history: field terms (type:rescan, imported:>=2026-12) and free text."""
    query = search.parse(args.get("q", ""), search.SCANS)
    where, params = search.conditions(query, "scans")
    if query.text:
        where.append("(name LIKE ? OR filename LIKE ? OR source LIKE ? OR scan_type LIKE ? OR notes LIKE ?)")
        params += [f"%{query.text}%"] * 5
    return where, params


@bp.route("/", methods=["POST"])
@role_required("analyst")
def upload():
    file = request.files.get("file")
    if not file or not file.filename:
        flash("Choose a file to import.", "danger")
        return redirect(url_for("imports.index"))
    filename = secure_filename(file.filename)
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext not in current_app.config["ALLOWED_IMPORT_EXTENSIONS"]:
        flash("Only CSV, JSON and XML files are accepted.", "danger")
        return redirect(url_for("imports.index"))

    scan_type = request.form.get("scan_type", "import")
    if scan_type not in ("baseline", "import", "rescan"):
        scan_type = "import"
    conn = get_db()
    try:
        stats = run_import(conn, filename, file.read(), g.user["username"], scan_type,
                           request.form.get("scan_name", "").strip() or None)
    except ImportErrorInvalid as exc:
        flash(f"Import failed: {exc}", "danger")
        return redirect(url_for("imports.index"))
    except Exception as exc:  # malformed XML etc.
        current_app.logger.exception("Import failed")
        flash(f"Import failed: the file could not be parsed ({exc.__class__.__name__}).", "danger")
        return redirect(url_for("imports.index"))

    # New CVEs are enriched from the offline NVD snapshot straight away; the
    # live NVD API can be queried later from the Threat Intelligence page.
    if stats["vulns_new"]:
        enrich_nvd(conn, current_app.config, online=False, limit=500)
    audit("IMPORT", f"{filename} ({scan_type}): {stats['new']} new, {stats['updated']} updated, "
                    f"{stats['closed']} verified fixed, {stats['reopened']} still vulnerable, "
                    f"{stats['needs_review']} not re-detected")
    session["import_result"] = {k: stats[k] for k in (
        "scan_id", "source", "total", "new", "updated", "closed", "reopened", "needs_review", "assets_total",
        "assets_new", "vulns_new", "services", "exposure_changed", "linked")} | {"scan_type": scan_type,
                                                                                 "filename": filename}
    msg = (f"{stats['source']} import complete: {stats['total']} findings processed "
           f"({stats['new']} new, {stats['updated']} updated, {stats['vulns_new']} new vulnerabilities)")
    if stats["source"] == "Nmap":
        msg = (f"Nmap discovery imported: {stats['assets_total']} hosts ({stats['assets_new']} new), "
               f"{stats['services']} open services, {stats['exposure_changed']} exposure changes, "
               f"{stats['linked']} findings linked to a service; affected findings were rescored")
    elif not stats["total"] and stats.get("assets_total"):
        msg = (f"Asset inventory imported: {stats['assets_total']} assets processed "
               f"({stats['assets_new']} new); their findings were rescored")
    if scan_type == "rescan":
        msg += (f". Reassessment: {stats['closed']} verified fixed, {stats['reopened']} still vulnerable, "
                f"{stats['needs_review']} not re-detected – needs review")
    flash(msg + ".", "success")
    for err in stats["errors"][:5]:
        flash(err, "warning")
    return redirect(url_for("imports.index"))


@bp.route("/template/<name>")
@login_required
def template(name):
    if name not in TEMPLATES:
        abort(404)
    return send_from_directory(os.path.join(current_app.config["DATA_DIR"], "samples"), TEMPLATES[name],
                               as_attachment=True)
