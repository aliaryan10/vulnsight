"""routes/assets.py - FR4 Asset management (inventory with business context).

Editing an asset's context (owner role, privilege, exposure, controls...) is
one of the main levers of the risk model: its findings are rescored
immediately and the change is written to the audit log.
"""
import ipaddress

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, url_for

from core import reference as ref, search
from core.database import bump_data_version, get_db, now_iso
from core.importer import asset_values, next_asset_tag
from core.risk_engine import asset_factors, rescore_asset
from core.security import audit, login_required, role_required
from routes import Sort, export_response, page_query, paginate

bp = Blueprint("assets", __name__, url_prefix="/assets")

SORTS = {"risk": ("risk_total", "desc"), "max": ("max_risk", "desc"), "tag": ("asset_tag", "asc"),
         "name": ("hostname", "asc"), "owner": ("owner_role", "asc"), "function": ("business_function", "asc"),
         "criticality": ("criticality", "desc"), "exposure": ("CASE exposure WHEN 'Internet-facing' THEN 4 "
                                                          "WHEN 'DMZ' THEN 3 WHEN 'Internal' THEN 2 ELSE 1 END", "desc"),
         "findings": ("open_findings", "desc"), "p1": ("p1_findings", "desc")}
FILTERS = {"type": "asset_type", "device_class": "device_class", "exposure": "exposure", "function": "business_function",
           "environment": "environment", "owner_role": "owner_role", "privilege": "privilege_level",
           "sensitivity": "data_sensitivity", "site": "site"}


def asset_filters(args):
    query = search.parse(args.get("q", ""), search.ASSETS)
    where, params = search.conditions(query, "assets")
    q = query.text.strip()
    if q:
        where.append("(asset_tag = ? OR hostname LIKE ? OR ip_address LIKE ? OR owner_name LIKE ? OR operating_system LIKE ?)")
        params += [q.upper(), f"%{q}%", f"{q}%", f"%{q}%", f"%{q}%"]
    for key, col in FILTERS.items():
        if args.get(key):
            where.append(f"{col} = ?")
            params.append(args[key])
    if args.get("criticality", "").isdigit():
        where.append("criticality = ?")
        params.append(int(args["criticality"]))
    if args.get("gaps") == "1":
        where.append("gaps > 0")
    return ("WHERE " + " AND ".join(where)) if where else "", params


@bp.route("/")
@login_required
def index():
    conn = get_db()
    where, params = asset_filters(request.args)
    sort = Sort(SORTS, "risk")
    rows, pager = paginate(conn, f"SELECT * FROM assets {where} ORDER BY {sort.sql}",
                           f"SELECT COUNT(*) FROM assets {where}", params, current_app.config["PAGE_SIZE"])
    sites = [r[0] for r in conn.execute("SELECT DISTINCT site FROM assets WHERE site IS NOT NULL ORDER BY 1")]
    return render_template("assets/list.html", assets=rows, pager=pager, filters=request.args, sites=sites, sort=sort,
                           sq=page_query(request.args.get("q", ""), "assets"))


@bp.route("/export.<fmt>")
@login_required
def export(fmt):
    where, params = asset_filters(request.args)
    cols = ["asset_tag", "hostname", "ip_address", "asset_type", "device_class", "operating_system", "site",
            "owner_name", "owner_role", "privilege_level", "business_function", "environment", "criticality",
            "data_sensitivity", "exposure", "ctl_edr", "ctl_waf", "ctl_segmentation", "open_findings",
            "p1_findings", "risk_total", "max_risk"]
    if fmt not in ("csv", "json"):
        abort(404)
    audit("EXPORT", f"assets as {fmt}")
    return export_response(fmt, "assets", cols,
                           f"SELECT {', '.join(cols)} FROM assets {where} ORDER BY {Sort(SORTS, 'risk').sql}", params)


@bp.route("/<int:asset_id>")
@login_required
def detail(asset_id):
    conn = get_db()
    asset = conn.execute("SELECT * FROM assets WHERE id = ?", (asset_id,)).fetchone() or abort(404)
    show = request.args.get("show", "active")
    cond = "f.status != 'Closed'" if show == "active" else "f.status = 'Closed'" if show == "closed" else "1 = 1"
    rows, pager = paginate(
        conn, f"""SELECT f.id, f.status, f.priority, f.risk_score, f.cvss_score, f.is_kev, f.due_date, f.port,
                         f.gaps, f.rules, v.vuln_ref, v.title, v.source
                    FROM findings f JOIN vulnerabilities v ON v.id = f.vuln_id
                   WHERE f.asset_id = ? AND {cond} ORDER BY f.risk_score DESC""",
        f"SELECT COUNT(*) FROM findings f WHERE f.asset_id = ? AND {cond}", [asset_id], 20)
    services = conn.execute("SELECT * FROM services WHERE asset_id = ? ORDER BY port", (asset_id,)).fetchall()
    summary = conn.execute("""SELECT SUM(status != 'Closed') active, SUM(status = 'Closed') closed,
                                     SUM(status != 'Closed' AND priority = 'P1') p1, SUM(status != 'Closed' AND priority = 'P2') p2,
                                     SUM(status != 'Closed' AND priority = 'P3') p3, SUM(status != 'Closed' AND priority = 'P4') p4,
                                     SUM(status != 'Closed' AND is_kev = 1) kev
                                FROM findings WHERE asset_id = ?""", (asset_id,)).fetchone()
    peers = conn.execute("""SELECT ROUND(AVG(risk_total)), ROUND(AVG(open_findings)) FROM assets
                             WHERE asset_type = ?""", (asset["asset_type"],)).fetchone()
    return render_template("assets/detail.html", asset=asset, findings=rows, pager=pager, services=services,
                           summary=summary, factors=asset_factors(dict(asset)), show=show, peers=peers,
                           filters=request.args)


def _validate(data: dict) -> list[str]:
    errors = []
    if not (data.get("hostname") or "").strip():
        errors.append("Hostname is required.")
    ip = (data.get("ip_address") or "").strip()
    if ip:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            errors.append("IP address is not valid.")
    return errors


@bp.route("/new", methods=["GET", "POST"])
@role_required("analyst")
def create():
    conn = get_db()
    if request.method == "POST":
        errors = _validate(request.form)
        if not errors:
            vals = asset_values(request.form)
            vals["asset_tag"] = next_asset_tag(conn)
            cur = conn.execute(f"INSERT INTO assets ({', '.join(vals)}) VALUES ({', '.join('?' * len(vals))})",
                               tuple(vals.values()))
            rescore_asset(conn, cur.lastrowid)
            bump_data_version(conn)
            conn.commit()
            audit("ASSET_CREATE", vals["asset_tag"])
            flash(f"Asset {vals['asset_tag']} created.", "success")
            return redirect(url_for("assets.detail", asset_id=cur.lastrowid))
        for e in errors:
            flash(e, "danger")
    return render_template("assets/form.html", asset=request.form or {}, ref=ref, mode="create")


@bp.route("/<int:asset_id>/edit", methods=["GET", "POST"])
@role_required("analyst")
def edit(asset_id):
    conn = get_db()
    asset = conn.execute("SELECT * FROM assets WHERE id = ?", (asset_id,)).fetchone() or abort(404)
    if request.method == "POST":
        errors = _validate(request.form)
        if not errors:
            before = dict(asset)
            vals = asset_values(request.form, before)
            conn.execute(f"UPDATE assets SET {', '.join(f'{k} = ?' for k in vals)}, updated_at = ? WHERE id = ?",
                         (*vals.values(), now_iso(), asset_id))
            old_risk = asset["risk_total"]
            n = rescore_asset(conn, asset_id)
            bump_data_version(conn)
            conn.commit()
            new_risk = conn.execute("SELECT risk_total FROM assets WHERE id = ?", (asset_id,)).fetchone()[0]
            changed = [f"{k}: {before[k]} -> {v}" for k, v in vals.items() if str(before.get(k)) != str(v)]
            audit("ASSET_UPDATE", f"{asset['asset_tag']} {'; '.join(changed)[:400]}")
            flash(f"Asset updated. {n} finding(s) rescored; open risk {old_risk:.0f} -> {new_risk:.0f}.", "success")
            return redirect(url_for("assets.detail", asset_id=asset_id))
        for e in errors:
            flash(e, "danger")
    return render_template("assets/form.html", asset=dict(asset), ref=ref, mode="edit")
