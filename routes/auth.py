"""routes/auth.py - Sign in, create account (self-registration) and sign out.

New accounts are created with status 'pending' and the read-only 'viewer'
role. An administrator approves them (Users page) before they can sign in,
so registration cannot be used to gain access on its own.
"""
import time

from flask import Blueprint, current_app, flash, g, redirect, render_template, request, session, url_for

from werkzeug.security import check_password_hash

from core import totp
from core.database import get_db, now_iso
from core.security import (USERNAME_RE, audit, authenticate, create_user, hash_password, is_locked,
                           login_required, login_user, password_problems, record_failure,
                           uses_default_password)

bp = Blueprint("auth", __name__)


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("dashboard.index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        locked = is_locked(username)
        if locked:
            flash(f"Too many failed attempts. Try again in {locked // 60 + 1} minute(s).", "danger")
            audit("LOGIN_BLOCKED", "Account temporarily locked", username)
        else:
            user = authenticate(username, request.form.get("password", ""))
            if user and user["status"] == "pending":
                flash("Your account is waiting for administrator approval.", "warning")
                audit("LOGIN_PENDING", "", username)
            elif user and user["status"] == "disabled":
                flash("This account has been disabled. Contact an administrator.", "danger")
                audit("LOGIN_DISABLED", "", username)
            elif user and user["totp_enabled"]:
                # password accepted; the session is not signed in until the second factor is checked
                default = uses_default_password(username, request.form.get("password", ""))
                session.clear()
                session.update(mfa_user=user["id"], mfa_at=time.time(), mfa_next=request.args.get("next", ""),
                               mfa_pw_change=default)
                return redirect(url_for("auth.two_factor"))
            elif user:
                login_user(user)
                audit("LOGIN_SUCCESS", "", user["username"])
                if uses_default_password(username, request.form.get("password", "")):
                    return _ask_new_password(request.args.get("next", ""), user["username"])
                return redirect(_safe_next(request.args.get("next", "")))
            else:
                flash("Invalid username or password.", "danger")
                audit("LOGIN_FAILED", "", username or "unknown")
    return render_template("auth/login.html")


def _safe_next(nxt: str) -> str:
    """Only local redirects are allowed (prevents open-redirect attacks)."""
    return nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("dashboard.index")


def _ask_new_password(nxt: str, username: str):
    """The account still has its installation password: it must be changed before anything else."""
    session["pw_change"] = True
    session["pw_next"] = nxt
    audit("PASSWORD_CHANGE_REQUIRED", "default password at sign-in", username)
    return redirect(url_for("auth.new_password"))


@bp.route("/login/new-password", methods=["GET", "POST"])
@login_required
def new_password():
    """Set a new password: required at the first sign-in of an account that has its default password."""
    if not session.get("pw_change"):
        return redirect(url_for("dashboard.index"))
    conn = get_db()
    me = conn.execute("SELECT id, username, password_hash FROM users WHERE id = ?", (g.user["id"],)).fetchone()
    errors = {}
    if request.method == "POST":
        new, confirm = request.form.get("new", ""), request.form.get("confirm", "")
        problems = password_problems(new, me["username"])
        if problems:
            errors["new"] = "The new password needs " + ", ".join(problems) + "."
        elif check_password_hash(me["password_hash"], new) or new in current_app.config.get("DEFAULT_PASSWORDS", {}).values():
            errors["new"] = "Choose a password different from the default one."
        elif new != confirm:
            errors["confirm"] = "The passwords do not match."
        if not errors:
            conn.execute("UPDATE users SET password_hash = ?, password_changed_at = ? WHERE id = ?",
                         (hash_password(new), now_iso(), me["id"]))
            conn.commit()
            session.pop("pw_change", None)
            audit("PASSWORD_CHANGE", "default password replaced at first sign-in")
            flash("Your new password is set.", "success")
            return redirect(_safe_next(session.pop("pw_next", "")))
    return render_template("auth/new_password.html", errors=errors, bare=True)   # no app shell yet


MFA_SECONDS = 300


@bp.route("/login/two-factor", methods=["GET", "POST"])
def two_factor():
    """Second sign-in step: a code from the authenticator app, or a one-time recovery code."""
    uid = session.get("mfa_user")
    if not uid or time.time() - session.get("mfa_at", 0) > MFA_SECONDS:
        session.pop("mfa_user", None)
        if uid:
            flash("The sign-in took too long. Enter your password again.", "warning")
        return redirect(url_for("auth.login"))
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id = ? AND status = 'active'", (uid,)).fetchone()
    if not user or not user["totp_enabled"]:
        session.clear()
        return redirect(url_for("auth.login"))
    use_recovery = request.values.get("method") == "recovery"
    if request.method == "POST":
        locked = is_locked(user["username"])
        code = request.form.get("code", "")
        ok, how = False, ""
        if locked:
            flash(f"Too many failed attempts. Try again in {locked // 60 + 1} minute(s).", "danger")
            audit("LOGIN_BLOCKED", "Account temporarily locked (second factor)", user["username"])
            return render_template("auth/two_factor.html", use_recovery=use_recovery)
        if use_recovery:
            for r in conn.execute("SELECT id, code_hash FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
                                  (uid,)):
                if totp.check_recovery(r["code_hash"], code):
                    conn.execute("UPDATE recovery_codes SET used_at = ? WHERE id = ?", (now_iso(), r["id"]))
                    ok, how = True, "recovery code"
                    break
        else:
            step = totp.verify(user["totp_secret"], code, user["totp_last_step"])
            if step is not None:
                conn.execute("UPDATE users SET totp_last_step = ? WHERE id = ?", (step, uid))
                ok, how = True, "authenticator app"
        if ok:
            conn.commit()
            nxt = session.get("mfa_next", "")
            default = session.get("mfa_pw_change", False)
            login_user(user)
            audit("LOGIN_SUCCESS", f"two-factor: {how}", user["username"])
            if default:
                return _ask_new_password(nxt, user["username"])
            if how == "recovery code":
                left = conn.execute("SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
                                    (uid,)).fetchone()[0]
                flash(f"Signed in with a recovery code. {left} unused code(s) left; create new ones on your "
                      "profile if you are running low.", "warning" if left < 3 else "info")
            return redirect(_safe_next(nxt))
        if record_failure(user["username"]):
            session.clear()
            flash("Too many failed attempts. The account is locked for a few minutes.", "danger")
            audit("LOGIN_LOCKED", "second factor", user["username"])
            return redirect(url_for("auth.login"))
        audit("LOGIN_FAILED", "wrong second-factor code", user["username"])
        flash("That code is not valid. Check the time on your phone and try again." if not use_recovery
              else "That recovery code is not valid or has already been used.", "danger")
    return render_template("auth/two_factor.html", use_recovery=use_recovery)


@bp.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("dashboard.index"))
    if not current_app.config.get("ALLOW_REGISTRATION", True):
        flash("Self-registration is disabled. Ask an administrator for an account.", "info")
        return redirect(url_for("auth.login"))
    form = {k: request.form.get(k, "").strip() for k in ("full_name", "username", "email", "reason")}
    errors = {}
    if request.method == "POST":
        username = form["username"].lower()
        password = request.form.get("password", "")
        if len(form["full_name"]) < 3:
            errors["full_name"] = "Enter your full name."
        if not USERNAME_RE.match(username):
            errors["username"] = "3-32 characters: letters, numbers, dot, dash or underscore."
        elif get_db().execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            errors["username"] = "This username is already taken."
        if form["email"] and "@" not in form["email"]:
            errors["email"] = "Enter a valid e-mail address."
        problems = password_problems(password, username)
        if problems:
            errors["password"] = "Password needs " + ", ".join(problems) + "."
        elif password != request.form.get("confirm", ""):
            errors["confirm"] = "Passwords do not match."
        if not errors:
            create_user(get_db(), username, form["full_name"], password, role="viewer", status="pending",
                        email=form["email"] or None)
            audit("USER_REGISTERED", f"{username} requested access: {form['reason'][:200]}", username)
            flash("Account created. An administrator must approve it before you can sign in.", "success")
            return redirect(url_for("auth.login"))
    return render_template("auth/register.html", form=form, errors=errors)


@bp.route("/logout", methods=["POST"])
def logout():
    if g.user:
        audit("LOGOUT")
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))
