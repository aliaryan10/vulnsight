"""routes/auth.py - Sign in, create account (self-registration) and sign out.

New accounts are created with status 'pending' and the read-only 'viewer'
role. An administrator approves them (Users page) before they can sign in,
so registration cannot be used to gain access on its own.
"""
from flask import Blueprint, current_app, flash, g, redirect, render_template, request, session, url_for

from core.database import get_db
from core.security import (USERNAME_RE, audit, authenticate, create_user, is_locked, login_user,
                           password_problems)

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
            elif user:
                login_user(user)
                audit("LOGIN_SUCCESS", "", user["username"])
                nxt = request.args.get("next", "")
                # Only local redirects are allowed (prevents open-redirect attacks)
                return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("dashboard.index"))
            else:
                flash("Invalid username or password.", "danger")
                audit("LOGIN_FAILED", "", username or "unknown")
    return render_template("auth/login.html")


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
