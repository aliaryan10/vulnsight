"""
core/security.py - Application security controls.

Because this is a security tool holding sensitive vulnerability data, the
application itself follows secure-development practice:

  * Authentication     - salted password hashes (Werkzeug scrypt/pbkdf2)
  * Authorisation      - role-based access control: admin / analyst / viewer
  * Brute-force guard  - account lock-out after repeated failed logins (stored on the user,
                         so it survives a restart; unknown usernames are tracked in memory)
  * Two-factor sign-in - optional TOTP authenticator app with recovery codes (core/totp.py)
  * Session timeout    - signed out after IDLE_TIMEOUT_MINUTES without activity, and after
                         PERMANENT_SESSION_LIFETIME in any case
  * CSRF protection    - per-session token required on every POST form
  * Security headers   - CSP with nonces, X-Frame-Options, nosniff, etc.
  * Audit logging      - logins, imports, status changes, settings changes
"""
from __future__ import annotations

import os
import re
import secrets
import time
from datetime import datetime, timedelta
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


def _seconds_until(iso: str | None) -> int:
    if not iso:
        return 0
    try:
        left = (datetime.fromisoformat(iso) - datetime.fromisoformat(now_iso())).total_seconds()
    except ValueError:
        return 0
    return max(0, int(left))


def is_locked(username: str) -> int:
    """Return seconds remaining if the account is locked, else 0."""
    row = get_db().execute("SELECT locked_until FROM users WHERE username = ?", (username,)).fetchone()
    if row:
        return _seconds_until(row["locked_until"])
    entry = _failed_logins.get(username)            # unknown usernames: same behaviour, kept in memory
    if not entry:
        return 0
    count, since = entry
    remaining = current_app.config["LOCKOUT_SECONDS"] - (time.time() - since)
    if count >= current_app.config["MAX_LOGIN_ATTEMPTS"] and remaining > 0:
        return int(remaining)
    if remaining <= 0:
        _failed_logins.pop(username, None)
    return 0


def record_failure(username: str) -> bool:
    """Count a failed password or second-factor attempt. Returns True when this locks the account."""
    conn = get_db()
    row = conn.execute("SELECT id, failed_logins FROM users WHERE username = ?", (username,)).fetchone()
    limit = current_app.config["MAX_LOGIN_ATTEMPTS"]
    if row:
        count = (row["failed_logins"] or 0) + 1
        until = None
        if count >= limit:
            until = (datetime.fromisoformat(now_iso())
                     + timedelta(seconds=current_app.config["LOCKOUT_SECONDS"])).strftime("%Y-%m-%d %H:%M:%S")
            count = 0
        conn.execute("UPDATE users SET failed_logins = ?, locked_until = COALESCE(?, locked_until) WHERE id = ?",
                     (count, until, row["id"]))
        conn.commit()
        return until is not None
    count, since = _failed_logins.get(username, [0, time.time()])
    _failed_logins[username] = [count + 1, since]
    return count + 1 >= limit


def clear_failures(user_id: int) -> None:
    execute("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?", (user_id,))


def authenticate(username: str, password: str):
    """Check credentials. Returns the user row or None."""
    username = (username or "").strip().lower()
    user = get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    # check_password_hash is always called so response time does not reveal valid usernames
    valid = check_password_hash(user["password_hash"] if user else hash_password("dummy"), password or "")
    if user and valid:
        _failed_logins.pop(username, None)
        return user          # caller checks status, then the second factor, then clears the counter
    record_failure(username)
    return None


def login_user(user) -> None:
    session.clear()                              # prevents session fixation
    session["user_id"] = user["id"]
    session["csrf_token"] = secrets.token_hex(32)
    session["last_seen"] = time.time()
    session.permanent = True
    execute("UPDATE users SET last_login = ?, failed_logins = 0, locked_until = NULL WHERE id = ?",
            (now_iso(), user["id"]))


def load_current_user() -> None:
    uid = session.get("user_id")
    idle = current_app.config.get("IDLE_TIMEOUT_MINUTES", 30) * 60
    if uid and idle and time.time() - session.get("last_seen", time.time()) > idle:
        session.clear()                          # idle timeout
        g.timed_out = True
        uid = None
    elif uid and request.endpoint not in ("static", "intel.job_status"):
        session["last_seen"] = time.time()       # background polling does not keep a session alive
    g.user = get_db().execute("SELECT id, username, full_name, email, role FROM users WHERE id = ? AND status = 'active'",
                              (uid,)).fetchone() if uid else None


# ---- Default passwords -------------------------------------------------------
# The accounts created at installation (admin, analyst, viewer and the named analysts) start with
# published passwords. While an account still has its default password, the first sign-in leads to
# "Set a new password" and nothing else can be opened until it is changed.
PASSWORD_CHANGE_OPEN = {"auth.new_password", "auth.logout", "static"}


def uses_default_password(username: str, password: str) -> bool:
    """True when `password` (just accepted at sign-in) is the account's installation default."""
    default = current_app.config.get("DEFAULT_PASSWORDS", {}).get((username or "").lower())
    return bool(default) and secrets.compare_digest(default.encode(), (password or "").encode())


def require_new_password():
    """Send a signed-in user who still has a default password to the change page."""
    if g.get("user") is not None and session.get("pw_change") and request.endpoint not in PASSWORD_CHANGE_OPEN:
        if request.headers.get("X-Requested-With") == "fetch" or request.accept_mimetypes.best == "application/json":
            abort(403)
        return redirect(url_for("auth.new_password"))
    return None


# ---- Access-control decorators -----------------------------------------------
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            if g.get("timed_out"):
                minutes = current_app.config.get("IDLE_TIMEOUT_MINUTES", 30)
                flash(f"You were signed out after {minutes} minutes without activity. Please sign in again.", "info")
            return redirect(url_for("auth.login", next=request.full_path.rstrip("?")))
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
        "style-src 'self' 'unsafe-inline'; "
        "font-src 'self'; img-src 'self' data:; connect-src 'self'; "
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
        return require_new_password()

    app.after_request(set_security_headers)
    app.jinja_env.globals.update(csrf_token=csrf_token, can=can)


# ---- Secret key ---------------------------------------------------------------------------
def load_secret_key(path: str) -> str:
    """The key stored in `path`, generated on first use (64 hex characters, readable by the
    owner only). Created atomically, so two processes starting together share one key."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        with open(path, encoding="ascii") as fh:
            key = fh.read().strip()
        if len(key) >= 32:
            return key
        fd = os.open(path, os.O_WRONLY | os.O_TRUNC, 0o600)   # empty or damaged: replace it
    key = secrets.token_hex(32)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(key + "\n")
    return key
