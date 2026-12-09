"""routes/admin.py - Risk-model settings & calculator, users (approval) and audit log."""
from flask import Blueprint, abort, flash, g, jsonify, redirect, render_template, request, url_for

from core import methodology
from core import analytics
from core import reference as ref
from core.database import get_db, now_iso
from core.risk_engine import (COMPONENTS, DEFAULT_BANDS, DEFAULT_BUDGET, DEFAULT_CONTROLS_CAP, DEFAULT_SLA_DAYS,
                              RULE_TEXT, Model, calculate, load_model, recalculate_all, save_model)
from core.security import USERNAME_RE, audit, create_user, login_required, password_problems, role_required
from routes import Sort, paginate, zip_csv_response

bp = Blueprint("admin", __name__)

# Validation scenarios shown on the Risk Model page: the SAME vulnerability on
# different assets, to show that context changes the priority (mentor feedback).
BASE_VULN = {"source": "NVD", "cve_id": "CVE-X", "cvss_score": 7.8, "cvss_vector": "CVSS:3.1/AV:L", "epss": 0.04}
SCENARIOS = [
    ("CEO laptop", {"asset_type": "Laptop", "owner_role": "Chief Executive Officer (CEO)", "privilege_level": "Standard",
                    "criticality": 4, "data_sensitivity": "Restricted", "environment": "Corporate / End-User",
                    "exposure": "Internal", "ctl_edr": "Verified"}, BASE_VULN),
    ("Finance officer laptop", {"asset_type": "Laptop", "owner_role": "Finance / Payments Officer", "privilege_level": "Standard",
                                "criticality": 3, "data_sensitivity": "Restricted", "environment": "Corporate / End-User",
                                "exposure": "Internal", "ctl_edr": "Verified"}, BASE_VULN),
    ("Employee laptop", {"asset_type": "Laptop", "owner_role": "Employee", "privilege_level": "Standard", "criticality": 2,
                         "data_sensitivity": "Internal", "environment": "Corporate / End-User", "exposure": "Internal",
                         "ctl_edr": "Verified"}, BASE_VULN),
    ("Intern laptop", {"asset_type": "Laptop", "owner_role": "Intern", "privilege_level": "Standard", "criticality": 1,
                       "data_sensitivity": "Internal", "environment": "Corporate / End-User", "exposure": "Internal",
                       "ctl_edr": "Verified"}, BASE_VULN),
    ("Intern laptop with admin rights", {"asset_type": "Laptop", "owner_role": "Intern", "privilege_level": "Administrator",
                                         "criticality": 1, "data_sensitivity": "Internal", "environment": "Corporate / End-User",
                                         "exposure": "Internal", "ctl_edr": "Claimed"}, BASE_VULN),
    ("Payment server (production)", {"asset_type": "Application Server", "owner_role": "Shared / Service Account",
                                     "privilege_level": "Administrator", "criticality": 4, "data_sensitivity": "Restricted",
                                     "environment": "Production", "exposure": "Internal", "ctl_edr": "Verified",
                                     "ctl_segmentation": "Verified"}, BASE_VULN),
    ("Same server in a lab sandbox", {"asset_type": "Virtual Machine", "owner_role": "Software Developer",
                                      "privilege_level": "Administrator", "criticality": 1, "data_sensitivity": "Public",
                                      "environment": "Lab / Sandbox", "exposure": "Isolated"}, BASE_VULN),
    ("Internet-facing VPN, CISA KEV", {"asset_type": "VPN Gateway", "owner_role": "Network Engineer",
                                       "privilege_level": "Administrator", "criticality": 4, "data_sensitivity": "Confidential",
                                       "environment": "Production", "exposure": "Internet-facing"},
     {"source": "NVD", "cve_id": "CVE-X", "cvss_score": 9.8, "cvss_vector": "x", "in_kev": 1}),
    ("Low-severity issue on public web", {"asset_type": "Web Server", "owner_role": "Shared / Service Account",
                                          "privilege_level": "Administrator", "criticality": 3, "data_sensitivity": "Public",
                                          "environment": "Production", "exposure": "Internet-facing", "ctl_waf": "Verified"},
     {"source": "Non-CVE", "cvss_score": 3.7, "cvss_vector": "x", "exploit_maturity": "Proof-of-Concept"}),
]


def _scenario_rows(model):
    rows = []
    for name, asset, vuln in SCENARIOS:
        asset = {**asset, "device_class": ref.ASSET_TYPES[asset["asset_type"]]}
        r = calculate(asset, vuln, 0, model)
        rows.append({"name": name, "asset": asset, "vuln": vuln, "r": r})
    return rows


@bp.route("/risk-model")
@login_required
def risk_model():
    conn = get_db()
    model = load_model(conn)
    return render_template("admin/risk_model.html", model=model, budget=model.normalised_budget(), method=methodology,
                           components=COMPONENTS, rules=RULE_TEXT, ref=ref, scenarios=_scenario_rows(model),
                           dist=analytics.distributions(conn), defaults={"budget": DEFAULT_BUDGET,
                           "bands": DEFAULT_BANDS, "sla": DEFAULT_SLA_DAYS, "cap": DEFAULT_CONTROLS_CAP})


@bp.route("/risk-model", methods=["POST"])
@role_required("admin")
def save_risk_model():
    conn = get_db()
    if request.form.get("reset") == "1":
        model = Model()
    else:
        f = request.form
        budget = {k: f.get(f"budget_{k}", type=float) for k in DEFAULT_BUDGET}
        bands = {k: f.get(f"band_{k}", type=float) for k in DEFAULT_BANDS}
        sla = {k: f.get(f"sla_{k}", type=int) for k in DEFAULT_SLA_DAYS}
        cap = f.get("controls_cap", type=float)
        problems = []
        if any(v is None or v < 0 for v in budget.values()) or sum(v or 0 for v in budget.values()) <= 0:
            problems.append("Component points must be positive numbers.")
        if any(v is None for v in bands.values()) or not (100 >= bands["P1"] > bands["P2"] > bands["P3"] > 0):
            problems.append("Priority bands must satisfy 100 >= P1 > P2 > P3 > 0.")
        if any(v is None or not 1 <= v <= 365 for v in sla.values()):
            problems.append("SLA days must be between 1 and 365.")
        if cap is None or not 0 <= cap <= 30:
            problems.append("The controls cap must be between 0 and 30 points.")
        if problems:
            for p in problems:
                flash(p, "danger")
            return redirect(url_for("admin.risk_model"))
        model = Model(budget=budget, controls_cap=cap, bands=bands, sla=sla)
    save_model(conn, model)
    n = recalculate_all(conn)
    from core.database import bump_data_version
    bump_data_version(conn)
    conn.commit()
    audit("RISK_MODEL_UPDATE", f"budget={model.budget} bands={model.bands} sla={model.sla} cap={model.controls_cap}")
    flash(f"Risk model saved. {n:,} findings rescored and re-prioritised.", "success")
    return redirect(url_for("admin.risk_model"))


@bp.route("/api/risk-preview")
@login_required
def risk_preview():
    """Live calculator on the Risk Model page - runs the real engine, not a JavaScript copy."""
    a = request.args
    asset = {"asset_type": a.get("asset_type", "Laptop"), "criticality": a.get("criticality", 2, type=int),
             "data_sensitivity": a.get("data_sensitivity"), "environment": a.get("environment"),
             "exposure": a.get("exposure"), "privilege_level": a.get("privilege_level"),
             "owner_role": a.get("owner_role"), "ctl_edr": a.get("ctl_edr"), "ctl_waf": a.get("ctl_waf"),
             "ctl_segmentation": a.get("ctl_segmentation")}
    asset["device_class"] = ref.ASSET_TYPES.get(asset["asset_type"], "Server")
    kind = a.get("kind", "cve")
    vuln = {"cvss_score": a.get("cvss", 0, type=float), "cvss_vector": "calculator",
            "in_kev": a.get("kev") == "1", "source": "NVD" if kind == "cve" else "Non-CVE",
            "cve_id": "CVE" if kind == "cve" else None,
            "epss": a.get("epss", type=float) if a.get("epss") not in (None, "") else None,
            "exploit_maturity": a.get("maturity", "Unknown")}
    r = calculate(asset, vuln, a.get("port", 0, type=int), load_model(get_db()))
    return jsonify(score=r.score, priority=r.priority, base=r.base, components=r.components,
                   rules=[f"{x}: {RULE_TEXT[x]}" for x in r.rules], gaps=r.gaps)


AUDIT_SORTS = {"when": ("id", "desc"), "user": ("username", "asc"), "action": ("action", "asc"),
               "details": ("details", "asc"), "ip": ("ip_address", "asc", True)}
USER_SORTS = {"user": ("username", "asc"), "email": ("email", "asc", True),
              "status": ("CASE status WHEN 'pending' THEN 0 WHEN 'active' THEN 1 ELSE 2 END", "asc"),
              "role": ("CASE role WHEN 'admin' THEN 0 WHEN 'analyst' THEN 1 ELSE 2 END", "asc"),
              "last_login": ("last_login", "desc", True), "mfa": ("totp_enabled", "desc")}


@bp.route("/audit")
@role_required("admin")
def audit_log():
    conn = get_db()
    action = request.args.get("action", "")
    where = "WHERE action = ?" if action else ""
    sort = Sort(AUDIT_SORTS, "when")
    rows, pager = paginate(conn, f"SELECT * FROM audit_log {where} ORDER BY {sort.sql}",
                           f"SELECT COUNT(*) FROM audit_log {where}", [action] if action else [], 40)
    actions = [r[0] for r in conn.execute("SELECT DISTINCT action FROM audit_log ORDER BY 1")]
    return render_template("admin/audit.html", rows=rows, pager=pager, actions=actions, filters=request.args,
                           sort=sort)


@bp.route("/users", methods=["GET", "POST"])
@role_required("admin")
def users():
    conn = get_db()
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "analyst")
        problems = password_problems(password, username)
        if not USERNAME_RE.match(username) or role not in ("admin", "analyst", "viewer"):
            flash("Usernames are 3-32 characters (letters, numbers, dot, dash, underscore).", "danger")
        elif problems:
            flash("Password needs " + ", ".join(problems) + ".", "danger")
        elif conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            flash("That username already exists.", "danger")
        else:
            create_user(conn, username, request.form.get("full_name", "").strip() or username, password, role,
                        email=request.form.get("email", "").strip() or None)
            audit("USER_CREATE", f"{username} ({role})")
            flash(f"User {username} created.", "success")
        return redirect(url_for("admin.users"))
    sort = Sort(USER_SORTS, "status")
    rows = conn.execute(f"""SELECT id, username, full_name, email, role, status, last_login, created_at,
                                   totp_enabled, totp_enabled_at, locked_until,
                                   locked_until > datetime('now') AS locked FROM users
                            ORDER BY {sort.sql}""").fetchall()
    mfa = sum(1 for r in rows if r["totp_enabled"] and r["status"] == "active")
    active = sum(1 for r in rows if r["status"] == "active")
    return render_template("admin/users.html", users=rows, sort=sort, filters=request.args, mfa=mfa, active=active)


@bp.route("/users/<int:user_id>/<action>", methods=["POST"])
@role_required("admin")
def user_action(user_id, action):
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone() or abort(404)
    if user_id == g.user["id"]:
        flash("You cannot change your own account here.", "danger")
        return redirect(url_for("admin.users"))
    if action == "approve" and user["status"] == "pending":
        role = request.form.get("role", "viewer")
        role = role if role in ("viewer", "analyst", "admin") else "viewer"
        conn.execute("UPDATE users SET status = 'active', role = ? WHERE id = ?", (role, user_id))
        msg = f"{user['username']} approved as {role}."
    elif action == "reject" and user["status"] == "pending":
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        msg = f"Registration of {user['username']} rejected."
    elif action == "toggle" and user["status"] in ("active", "disabled"):
        new = "disabled" if user["status"] == "active" else "active"
        conn.execute("UPDATE users SET status = ? WHERE id = ?", (new, user_id))
        msg = f"{user['username']} {new}."
    elif action == "reset2fa" and user["totp_enabled"]:
        conn.execute("UPDATE users SET totp_enabled = 0, totp_secret = NULL, totp_last_step = NULL, "
                     "totp_enabled_at = NULL WHERE id = ?", (user_id,))
        conn.execute("DELETE FROM recovery_codes WHERE user_id = ?", (user_id,))
        msg = f"Two-factor sign-in reset for {user['username']}; they can set it up again from their profile."
    elif action == "unlock":
        conn.execute("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?", (user_id,))
        msg = f"{user['username']} unlocked."
    elif action == "role":
        role = request.form.get("role")
        if role not in ("viewer", "analyst", "admin"):
            abort(400)
        conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
        msg = f"{user['username']} is now {role}."
    else:
        abort(400)
    conn.commit()
    audit("USER_" + action.upper(), msg)
    flash(msg, "success")
    return redirect(url_for("admin.users"))



EXPORT_TABLES = [
    ("assets.csv", "SELECT * FROM assets ORDER BY id"),
    ("vulnerabilities.csv", "SELECT * FROM vulnerabilities ORDER BY id"),
    ("findings.csv", "SELECT * FROM findings ORDER BY id"),
    ("scans.csv", "SELECT * FROM scans ORDER BY id"),
]


@bp.route("/admin/export-data.zip")
@role_required("admin")
def export_data():
    """Full dataset as a ZIP of CSV files (assets, vulnerabilities, findings, scans)."""
    conn = get_db()
    counts = {name: conn.execute(f"SELECT COUNT(*) FROM {name[:-4]}").fetchone()[0] for name, _ in EXPORT_TABLES}
    stamp = now_iso()
    readme = (f"VulnSight data export\nCreated {stamp} UTC by {g.user['username']}\n\n"
              + "\n".join(f"{name:22} {n:>9,} rows" for name, n in counts.items())
              + "\n\nOne row per record, all columns, UTF-8 CSV. Values starting with = + - @ are prefixed\n"
                "with an apostrophe so spreadsheet programs do not run them as formulas.\n")
    audit("DATA_EXPORT", ", ".join(f"{k} {v}" for k, v in counts.items()))
    return zip_csv_response(f"vulnsight-data-{stamp[:10]}.zip", EXPORT_TABLES, readme)
