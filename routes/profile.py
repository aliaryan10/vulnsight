"""routes/profile.py - My profile: display name, email, password and two-factor sign-in."""
import re

from flask import Blueprint, current_app, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash

from core import qr, totp
from core.database import get_db, now_iso
from core.security import audit, hash_password, login_required, password_problems

bp = Blueprint("profile", __name__, url_prefix="/profile")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _me():
    return get_db().execute("SELECT * FROM users WHERE id = ?", (g.user["id"],)).fetchone()


@bp.route("/", methods=["GET", "POST"])
@login_required
def index():
    conn = get_db()
    me = _me()
    errors, form = {}, {"full_name": me["full_name"], "email": me["email"] or ""}
    if request.method == "POST":
        form = {k: request.form.get(k, "").strip() for k in ("full_name", "email")}
        if not 3 <= len(form["full_name"]) <= 80:
            errors["full_name"] = "Enter a display name of 3 to 80 characters."
        if form["email"] and (len(form["email"]) > 120 or not EMAIL_RE.match(form["email"])):
            errors["email"] = "Enter a valid email address, or leave it empty."
        if not errors:
            conn.execute("UPDATE users SET full_name = ?, email = ? WHERE id = ?",
                         (form["full_name"], form["email"] or None, me["id"]))
            conn.commit()
            changed = [k for k in ("full_name", "email") if (me[k] or "") != form[k]]
            audit("PROFILE_UPDATE", "changed " + (", ".join(changed) or "nothing"))
            flash("Profile saved.", "success")
            return redirect(url_for("profile.index"))
    codes_left = conn.execute("SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
                              (me["id"],)).fetchone()[0]
    activity = conn.execute("""SELECT created_at, action, details, ip_address FROM audit_log WHERE username = ?
                                 AND action IN ('LOGIN_SUCCESS', 'LOGIN_FAILED', 'LOGIN_BLOCKED', 'LOGIN_LOCKED',
                                                'PASSWORD_CHANGE', 'MFA_ENABLE', 'MFA_DISABLE', 'MFA_RECOVERY_RESET',
                                                'PROFILE_UPDATE')
                                 ORDER BY id DESC LIMIT 8""", (me["username"],)).fetchall()
    return render_template("profile/index.html", me=me, form=form, errors=errors, codes_left=codes_left,
                           activity=activity, pw_errors=session.pop("pw_errors", {}))


@bp.route("/password", methods=["POST"])
@login_required
def password():
    conn = get_db()
    me = _me()
    current, new, confirm = (request.form.get(k, "") for k in ("current", "new", "confirm"))
    errors = {}
    if not check_password_hash(me["password_hash"], current):
        errors["current"] = "Your current password is not correct."
        audit("PASSWORD_CHANGE_FAILED", "wrong current password")
    else:
        problems = password_problems(new, me["username"])
        if problems:
            errors["new"] = "The new password needs " + ", ".join(problems) + "."
        elif check_password_hash(me["password_hash"], new):
            errors["new"] = "Choose a password different from the current one."
        elif new != confirm:
            errors["confirm"] = "The passwords do not match."
    if errors:
        session["pw_errors"] = errors
        flash("The password was not changed.", "danger")
        return redirect(url_for("profile.index") + "#password")
    conn.execute("UPDATE users SET password_hash = ?, password_changed_at = ? WHERE id = ?",
                 (hash_password(new), now_iso(), me["id"]))
    conn.commit()
    audit("PASSWORD_CHANGE", "")
    flash("Password changed.", "success")
    return redirect(url_for("profile.index"))


# ---- two-factor sign-in ----------------------------------------------------------------------
@bp.route("/two-factor/setup", methods=["GET", "POST"])
@login_required
def mfa_setup():
    me = _me()
    if me["totp_enabled"]:
        flash("Two-factor sign-in is already on.", "info")
        return redirect(url_for("profile.index"))
    secret = session.get("totp_setup") or totp.new_secret()
    session["totp_setup"] = secret
    error = None
    if request.method == "POST":
        step = totp.verify(secret, request.form.get("code", ""))
        if step is None:
            error = "That code does not match. Make sure the time on your phone is correct, then try the newest code."
        else:
            conn = get_db()
            codes = totp.new_recovery_codes()
            conn.execute("UPDATE users SET totp_secret = ?, totp_enabled = 1, totp_last_step = ?, totp_enabled_at = ? "
                         "WHERE id = ?", (secret, step, now_iso(), me["id"]))
            _store_codes(conn, me["id"], codes)
            conn.commit()
            session.pop("totp_setup", None)
            session["new_recovery_codes"] = codes
            audit("MFA_ENABLE", "authenticator app")
            flash("Two-factor sign-in is on. Save your recovery codes now.", "success")
            return redirect(url_for("profile.recovery_codes"))
    uri = totp.provisioning_uri(secret, me["username"], current_app.config.get("TWO_FACTOR_ISSUER", "VulnSight"))
    return render_template("profile/mfa_setup.html", qr_svg=qr.svg(uri, scale=5), key=totp.grouped(secret),
                           error=error)


def _store_codes(conn, user_id, codes):
    conn.execute("DELETE FROM recovery_codes WHERE user_id = ?", (user_id,))
    conn.executemany("INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)",
                     [(user_id, totp.hash_recovery(c)) for c in codes])


@bp.route("/two-factor/recovery-codes")
@login_required
def recovery_codes():
    """Shown once, right after they are created."""
    codes = session.pop("new_recovery_codes", None)
    if not codes:
        flash("Recovery codes are shown only once. Create new ones if you lost them.", "info")
        return redirect(url_for("profile.index"))
    return render_template("profile/recovery_codes.html", codes=codes)


def _second_factor_ok(me, code) -> bool:
    conn = get_db()
    step = totp.verify(me["totp_secret"], code, me["totp_last_step"])
    if step is not None:
        conn.execute("UPDATE users SET totp_last_step = ? WHERE id = ?", (step, me["id"]))
        return True
    for r in conn.execute("SELECT id, code_hash FROM recovery_codes WHERE user_id = ? AND used_at IS NULL", (me["id"],)):
        if totp.check_recovery(r["code_hash"], code):
            conn.execute("UPDATE recovery_codes SET used_at = ? WHERE id = ?", (now_iso(), r["id"]))
            return True
    return False


@bp.route("/two-factor/recovery-codes", methods=["POST"])
@login_required
def new_recovery_codes():
    me = _me()
    if not me["totp_enabled"]:
        return redirect(url_for("profile.index"))
    if not _second_factor_ok(me, request.form.get("code", "")):
        flash("Enter a current code from your authenticator app to create new recovery codes.", "danger")
        return redirect(url_for("profile.index") + "#two-factor")
    conn = get_db()
    codes = totp.new_recovery_codes()
    _store_codes(conn, me["id"], codes)
    conn.commit()
    session["new_recovery_codes"] = codes
    audit("MFA_RECOVERY_RESET", "")
    flash("New recovery codes created. The old ones no longer work.", "success")
    return redirect(url_for("profile.recovery_codes"))


@bp.route("/two-factor/disable", methods=["POST"])
@login_required
def mfa_disable():
    me = _me()
    if not me["totp_enabled"]:
        return redirect(url_for("profile.index"))
    if not check_password_hash(me["password_hash"], request.form.get("password", "")) \
            or not _second_factor_ok(me, request.form.get("code", "")):
        get_db().commit()
        flash("Two-factor sign-in was not turned off: enter your password and a current code.", "danger")
        return redirect(url_for("profile.index") + "#two-factor")
    conn = get_db()
    conn.execute("UPDATE users SET totp_enabled = 0, totp_secret = NULL, totp_last_step = NULL, totp_enabled_at = NULL "
                 "WHERE id = ?", (me["id"],))
    conn.execute("DELETE FROM recovery_codes WHERE user_id = ?", (me["id"],))
    conn.commit()
    audit("MFA_DISABLE", "")
    flash("Two-factor sign-in is off.", "info")
    return redirect(url_for("profile.index"))
