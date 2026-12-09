"""routes/vulnerabilities.py - Vulnerability catalogue and intelligence view (FR2, FR4).

* Catalogue of all 5,000 vulnerabilities (real CVEs + synthetic), filterable.
* Detail page with the Intelligence panel: NVD description, CVSS vector
  breakdown, CWE, EPSS probability/percentile, CISA KEV status and the assets
  affected. Real CVEs can be refreshed from NVD + EPSS on demand.
* Add Vulnerability: look a CVE up in NVD (live, or the offline snapshot), or
  describe a custom / synthetic vulnerability with a CVSS v3.1 vector.
"""
import re

from flask import Blueprint, abort, current_app, flash, g, jsonify, redirect, render_template, request, url_for

from core import jobs, reference as ref, search
from core.cvss import LABELS as CVSS_LABELS, base_score, explain, severity
from core.database import bump_data_version, get_db, now_iso
from core.enrichment import apply_nvd, enrich_nvd, lookup_cve
from core.risk_engine import rescore_vulnerability, vuln_factors
from core.security import audit, login_required, role_required
from routes import Sort, export_response, page_query, paginate

bp = Blueprint("vulns", __name__, url_prefix="/vulnerabilities")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
SORTS = {"findings": ("open_findings", "desc"), "cvss": ("cvss_score", "desc"), "epss": ("epss", "desc", True),
         "newest": ("published", "desc", True), "ref": ("vuln_ref", "asc"), "title": ("title", "asc"),
         "exploit": ("in_kev, CASE exploit_maturity WHEN 'High' THEN 4 WHEN 'Functional' THEN 3 "
                     "WHEN 'Proof-of-Concept' THEN 2 WHEN 'Unproven' THEN 1 ELSE 0 END", "desc"),
         "assets": ("affected_assets", "desc")}


def vuln_filters(args):
    query = search.parse(args.get("q", ""), search.VULNS)
    where, params = search.conditions(query, "vulnerabilities")
    q = query.text.strip()
    if q:
        if re.match(r"^(CVE|VSA|SCN)-", q, re.I):
            where.append("vuln_ref LIKE ?")
            params.append(q.upper() + "%")
        elif re.match(r"^CWE-\d+$", q, re.I):
            where.append("cwe = ?")
            params.append(q.upper())
        else:
            where.append("(title LIKE ? OR product LIKE ? OR description LIKE ?)")
            params += [f"%{q}%"] * 3
    for key, col in (("source", "source"), ("severity", "severity"), ("technology", "technology"),
                     ("maturity", "exploit_maturity"), ("intel", "intel_status"), ("category", "category")):
        if args.get(key):
            where.append(f"{col} = ?")
            params.append(args[key])
    if args.get("kev") == "1":
        where.append("in_kev = 1")
    if args.get("epss"):
        lo = {"50": .5, "10": .1, "1": .01}.get(args["epss"])
        if lo is not None:
            where.append("epss >= ?")
            params.append(lo)
    if args.get("active") == "1":
        where.append("open_findings > 0")
    return ("WHERE " + " AND ".join(where)) if where else "", params


@bp.route("/")
@login_required
def index():
    conn = get_db()
    where, params = vuln_filters(request.args)
    sort = Sort(SORTS, "findings")
    rows, pager = paginate(conn, f"""SELECT id, vuln_ref, source, title, technology, cwe, cvss_score, severity, epss,
                                            in_kev, exploit_maturity, intel_status, open_findings, affected_assets
                                       FROM vulnerabilities {where} ORDER BY {sort.sql}""",
                           f"SELECT COUNT(*) FROM vulnerabilities {where}", params, current_app.config["PAGE_SIZE"])
    techs = [r[0] for r in conn.execute("SELECT DISTINCT technology FROM vulnerabilities WHERE technology IS NOT NULL ORDER BY 1")]
    counts = conn.execute("""SELECT COUNT(*) total, SUM(source = 'NVD') nvd, SUM(source = 'Non-CVE') syn,
                                    SUM(source = 'Scanner') scn, SUM(in_kev) kev, SUM(intel_status = 'Pending') pending
                               FROM vulnerabilities""").fetchone()
    return render_template("vulns/list.html", vulns=rows, pager=pager, filters=request.args, techs=techs,
                           counts=counts, maturities=list(ref.EXPLOIT_MATURITY), sort=sort,
                           sq=page_query(request.args.get("q", ""), "vulnerabilities"))


@bp.route("/export.<fmt>")
@login_required
def export(fmt):
    where, params = vuln_filters(request.args)
    cols = ["vuln_ref", "source", "cve_id", "title", "technology", "product", "cwe", "cvss_score", "cvss_vector",
            "severity", "epss", "epss_percentile", "in_kev", "kev_date_added", "exploit_maturity", "intel_status",
            "published", "open_findings", "affected_assets"]
    if fmt not in ("csv", "json"):
        abort(404)
    audit("EXPORT", f"vulnerabilities as {fmt}")
    return export_response(fmt, "vulnerabilities", cols,
                           f"SELECT {', '.join(cols)} FROM vulnerabilities {where} ORDER BY {Sort(SORTS, 'findings').sql}", params)


@bp.route("/<int:vuln_id>")
@login_required
def detail(vuln_id):
    conn = get_db()
    v = conn.execute("SELECT * FROM vulnerabilities WHERE id = ?", (vuln_id,)).fetchone() or abort(404)
    kev = conn.execute("SELECT * FROM kev_catalog WHERE cve_id = ?", (v["cve_id"],)).fetchone() if v["cve_id"] else None
    rows, pager = paginate(
        conn, """SELECT f.id, f.status, f.priority, f.risk_score, f.port, f.due_date, f.first_seen,
                        a.id AS asset_id, a.hostname, a.asset_tag, a.asset_type, a.owner_role, a.exposure, a.environment
                   FROM findings f JOIN assets a ON a.id = f.asset_id
                  WHERE f.vuln_id = ? AND f.status != 'Closed' ORDER BY f.risk_score DESC""",
        "SELECT COUNT(*) FROM findings f WHERE f.vuln_id = ? AND f.status != 'Closed'", [vuln_id], 15)
    spread = conn.execute("""SELECT MIN(risk_score) lo, MAX(risk_score) hi, ROUND(AVG(risk_score), 1) avg,
                                    SUM(priority = 'P1') p1, SUM(priority = 'P2') p2, SUM(priority = 'P3') p3,
                                    SUM(priority = 'P4') p4, SUM(status = 'Closed') closed, COUNT(*) total
                               FROM findings WHERE vuln_id = ?""", (vuln_id,)).fetchone()
    by_type = conn.execute("""SELECT a.device_class, COUNT(*) n FROM findings f JOIN assets a ON a.id = f.asset_id
                               WHERE f.vuln_id = ? AND f.status != 'Closed' GROUP BY 1 ORDER BY 2 DESC""",
                           (vuln_id,)).fetchall()
    return render_template("vulns/detail.html", v=v, kev=kev, findings=rows, pager=pager, spread=spread,
                           by_type=by_type, vector=explain(v["cvss_vector"]), vf=vuln_factors(dict(v)),
                           filters=request.args)


@bp.route("/<int:vuln_id>/refresh", methods=["POST"])
@role_required("analyst")
def refresh(vuln_id):
    """Re-query NVD (and EPSS) for one CVE, then rescore its findings."""
    conn = get_db()
    v = conn.execute("SELECT id, cve_id FROM vulnerabilities WHERE id = ?", (vuln_id,)).fetchone() or abort(404)
    if not v["cve_id"]:
        flash("Only CVEs can be enriched from NVD. Non-CVE vulnerabilities keep the exploit maturity recorded with them.", "info")
        return redirect(url_for("vulns.detail", vuln_id=vuln_id))
    online = request.form.get("offline") != "1"
    stats = enrich_nvd(conn, current_app.config, [vuln_id], online=online)
    src = conn.execute("SELECT intel_source FROM vulnerabilities WHERE id = ?", (vuln_id,)).fetchone()[0]
    audit("INTEL_REFRESH", f"{v['cve_id']} from {src}")
    if stats["not_found"]:
        flash(f"{v['cve_id']} was not found in NVD or the offline snapshot.", "warning")
    else:
        flash(f"{v['cve_id']} refreshed from {src}. {stats['rescored']} finding(s) rescored."
              + (" NVD could not be reached, so the offline snapshot was used." if stats["online_failed"] else ""),
              "success" if not stats["online_failed"] else "info")
    return redirect(url_for("vulns.detail", vuln_id=vuln_id))


@bp.route("/lookup")
@role_required("analyst")
def lookup():
    """JSON helper for the Add Vulnerability form: fetch a CVE from NVD."""
    cve = request.args.get("cve", "").strip().upper()
    if not CVE_RE.match(cve):
        return jsonify({"error": "Enter a CVE ID such as CVE-2024-3400."}), 400
    existing = get_db().execute("SELECT id FROM vulnerabilities WHERE cve_id = ?", (cve,)).fetchone()
    if existing:
        return jsonify({"exists": True, "url": url_for("vulns.detail", vuln_id=existing[0])})
    rec, src = lookup_cve(cve, current_app.config, online=request.args.get("offline") != "1")
    if rec is None:
        return jsonify({"error": f"{cve} was not found in NVD (or NVD is unreachable and it is not in the offline snapshot)."}), 404
    return jsonify({"record": rec, "source": src})


@bp.route("/new", methods=["GET", "POST"])
@role_required("analyst")
def create():
    conn = get_db()
    form = {k: request.form.get(k, "").strip() for k in
            ("kind", "cve_id", "title", "description", "solution", "category", "technology", "product", "cwe",
             "cvss_vector", "exploit_maturity", "default_port", "service")}
    errors = {}
    if request.method == "POST":
        if form["kind"] == "cve":
            cve = form["cve_id"].upper()
            if not CVE_RE.match(cve):
                errors["cve_id"] = "Enter a valid CVE ID (CVE-YYYY-NNNN)."
            elif conn.execute("SELECT 1 FROM vulnerabilities WHERE cve_id = ?", (cve,)).fetchone():
                errors["cve_id"] = "This CVE is already in the catalogue."
            else:
                rec, src = lookup_cve(cve, current_app.config, online=False)   # snapshot now, live NVD later
                cur = conn.execute(
                    """INSERT INTO vulnerabilities (vuln_ref, source, cve_id, title, description, solution, technology,
                              default_port, service, exploit_maturity, intel_status, created_at)
                       VALUES (?, 'NVD', ?, ?, ?, ?, ?, ?, ?, 'Unknown', 'Pending', ?)""",
                    (cve, cve, form["title"] or (rec or {}).get("kev_name") or f"{cve}", (rec or {}).get("description"),
                     form["solution"] or "Apply the vendor security update referenced in the NVD record.",
                     form["technology"] or None, int(form["default_port"] or 0), form["service"] or None, now_iso()))
                vid = cur.lastrowid
                if rec:
                    apply_nvd(conn, vid, rec, src)
                rescore_vulnerability(conn, vid)
                bump_data_version(conn)
                conn.commit()
                audit("VULN_CREATE", f"{cve} ({src or 'not found - pending'})")
                app = current_app._get_current_object()
                jobs.start(app, f"vuln{vid}", lambda c: enrich_nvd(c, app.config, [vid], online=True),
                           lambda st: f"{st['live']} live, {st['offline']} from the snapshot, {st['not_found']} not found")
                found = f" with the {src} record" if rec else ""
                flash(f"{cve} added{found}. A live NVD refresh runs in the background; "
                      "reload the page in a moment to see it.", "success" if rec else "info")
                return redirect(url_for("vulns.detail", vuln_id=vid))
        else:
            if len(form["title"]) < 8:
                errors["title"] = "Give the vulnerability a descriptive title."
            try:
                score = base_score(form["cvss_vector"])
            except (ValueError, KeyError):
                errors["cvss_vector"] = "Enter a complete CVSS v3.1 vector (use the builder)."
                score = 0
            if not errors:
                year = now_iso()[:4]
                n = (conn.execute("SELECT COUNT(*) FROM vulnerabilities WHERE source = 'Non-CVE'").fetchone()[0] or 0) + 1
                ref_id = f"VSA-{year}-{n:05d}"
                while conn.execute("SELECT 1 FROM vulnerabilities WHERE vuln_ref = ?", (ref_id,)).fetchone():
                    n += 1
                    ref_id = f"VSA-{year}-{n:05d}"
                vector = form["cvss_vector"] if form["cvss_vector"].startswith("CVSS:") else "CVSS:3.1/" + form["cvss_vector"]
                cur = conn.execute(
                    """INSERT INTO vulnerabilities (vuln_ref, source, title, description, solution, category, technology,
                              vendor, product, cwe, cvss_score, cvss_vector, severity, default_port, service, published,
                              exploit_maturity, intel_status)
                       VALUES (?, 'Non-CVE', ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Not applicable')""",
                    (ref_id, form["title"], form["description"] or None, form["solution"] or None,
                     form["category"] or None, form["technology"] or None, form["product"] or None,
                     form["cwe"].upper() or None, score, vector, severity(score), int(form["default_port"] or 0),
                     form["service"] or None, now_iso()[:10],
                     form["exploit_maturity"] if form["exploit_maturity"] in ref.EXPLOIT_MATURITY else "Unknown"))
                rescore_vulnerability(conn, cur.lastrowid)
                audit("VULN_CREATE", ref_id)
                flash(f"{ref_id} added to the catalogue (CVSS {score}).", "success")
                return redirect(url_for("vulns.detail", vuln_id=cur.lastrowid))
    return render_template("vulns/form.html", form=form, errors=errors, ref=ref, cvss_labels=CVSS_LABELS)
