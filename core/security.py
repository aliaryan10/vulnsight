"""
core/security.py - Application security controls.

Because this is a security tool holding sensitive vulnerability data, the
application itself follows secure-development practice:

  * Authentication     - salted password hashes (Werkzeug scrypt/pbkdf2)
  * Authorisation      - role-based access control: admin / analyst / viewer
  * Brute-force guard  - account lock-out after repeated failed logins
  * CSRF protection    - per-session token required on every POST form
  * Security headers   - CSP with nonces, X-Frame-Options, nosniff, etc.
  * Audit logging      - logins, imports, status changes, settings changes
"""
from __future__ import annotations

import re
import secrets
import time
from functools import wraps

from flask import abort, current_app, flash, g, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from .database import execute, get_db, now_iso

ROLE_LEVEL = {"viewer": 1, "analyst": 2, "admin": 3}
_failed_logins: dict[str, list] = {}       # username -> [count, first_failure_time]


# ---- Passwords & users -------------------------------------------------------
def hash_password(password: str) -> str:
    return generate_password_hash(password)


def create_user(conn, username, full_name, password, role="analyst", status="active", email=None):
    conn.execute("INSERT INTO users (username, full_name, email, password_hash, role, status) VALUES (?, ?, ?, ?, ?, ?)",
                 (username.lower(), full_name, email, hash_password(password), role, status))
    conn.commit()


USERNAME_RE = re.compile(r"^[a-z0-9._-]{3,32}$")


def password_problems(password: str, username: str = "") -> list[str]:
    """Password policy used for registration and new accounts."""
    p = password or ""
    problems = []
    if len(p) < 10:
        problems.append("at least 10 characters")
    if not re.search(r"[A-Z]", p) or not re.search(r"[a-z]", p):
        problems.append("upper- and lower-case letters")
    if not re.search(r"\d", p):
        problems.append("a number")
    if not re.search(r"[^A-Za-z0-9]", p):
        problems.append("a symbol")
    if username and username.lower() in p.lower():
        problems.append("must not contain the username")
    return problems


def is_locked(username: str) -> int:
    """Return seconds remaining if the account is locked, else 0."""
    entry = _failed_logins.get(username)
    if not entry:
        return 0
    count, since = entry
    remaining = current_app.config["LOCKOUT_SECONDS"] - (time.time() - since)
    if count >= current_app.config["MAX_LOGIN_ATTEMPTS"] and remaining > 0:
        return int(remaining)
    if remaining <= 0:
        _failed_logins.pop(username, None)
    return 0


def authenticate(username: str, password: str):
    """Check credentials. Returns the user row or None."""
    username = (username or "").strip().lower()
    user = get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    # check_password_hash is always called so response time does not reveal valid usernames
    valid = check_password_hash(user["password_hash"] if user else hash_password("dummy"), password or "")
    if user and valid:
        _failed_logins.pop(username, None)
        return user          # caller checks user["status"] (pending / disabled)
    count, since = _failed_logins.get(username, [0, time.time()])
    _failed_logins[username] = [count + 1, since]
    return None


def login_user(user) -> None:
    session.clear()                              # prevents session fixation
    session["user_id"] = user["id"]
    session["csrf_token"] = secrets.token_hex(32)
    session.permanent = True
    execute("UPDATE users SET last_login = ? WHERE id = ?", (now_iso(), user["id"]))


def load_current_user() -> None:
    uid = session.get("user_id")
    g.user = get_db().execute("SELECT id, username, full_name, email, role FROM users WHERE id = ? AND status = 'active'",
                              (uid,)).fetchone() if uid else None


# ---- Access-control decorators -----------------------------------------------
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            return redirect(url_for("auth.login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def role_required(min_role: str):
    """Allow the view only for users at or above `min_role`."""
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if ROLE_LEVEL.get(g.user["role"], 0) < ROLE_LEVEL[min_role]:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


def can(min_role: str) -> bool:
    """Used in templates to show/hide buttons: {% if can('analyst') %}."""
    user = g.get("user")
    return bool(user) and ROLE_LEVEL.get(user["role"], 0) >= ROLE_LEVEL[min_role]


# ---- CSRF --------------------------------------------------------------------
def csrf_token() -> str:
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


def verify_csrf() -> None:
    """Reject any state-changing request without a valid token."""
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if not sent or not secrets.compare_digest(sent, session.get("csrf_token", "")):
            flash("Your session expired or the form was tampered with. Please try again.", "danger")
            abort(400)


# ---- Security headers ----------------------------------------------------------
def set_security_headers(response):
    nonce = g.get("csp_nonce", "")
    response.headers["Content-Security-Policy"] = (
        f"default-src 'self'; script-src 'self' 'nonce-{nonce}'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; "
        "frame-ancestors 'none'; form-action 'self'; base-uri 'self'")
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.endpoint != "static":
        response.headers["Cache-Control"] = "no-store"     # sensitive pages are never cached
    return response


# ---- Audit log ---------------------------------------------------------------
def audit(action: str, details: str = "", username: str | None = None) -> None:
    user = username or (g.user["username"] if g.get("user") else "anonymous")
    execute("INSERT INTO audit_log (username, action, details, ip_address) VALUES (?, ?, ?, ?)",
            (user, action, details[:500], request.remote_addr if request else None))


def init_app(app) -> None:
    @app.before_request
    def _before():
        g.csp_nonce = secrets.token_urlsafe(16)
        load_current_user()
        verify_csrf()

    app.after_request(set_security_headers)
    app.jinja_env.globals.update(csrf_token=csrf_token, can=can)
