"""
app.py - VulnSight entry point (Flask application factory).

Run the web application:
    python app.py                    -> http://127.0.0.1:5000

Command-line tools (flask --app app <command>):
    init-db       create an empty database with default users and settings
    seed-demo     regenerate the dataset (10k assets, 5k vulns, 500k findings) and build the database
    create-user   add a user account
    recalc        recalculate every risk score
    sync-intel    refresh CISA KEV, FIRST EPSS, NVD changes and pending NVD records (live, with offline fallback)
"""
import os

import click
from flask import Flask, g, render_template

from config import Config
from core import database, search, security, timeutil
from core import reference as ref
from core.analytics import overlap_text
from routes.saved import for_page as saved_filters
from core.risk_engine import CRITICALITY_LABELS, PRIORITY_LABELS, Model, save_model

DEFAULT_USERS = [
    # username, full name, password, role  (change these after first login!)
    ("admin", "System Administrator", "Admin@123", "admin"),
    ("analyst", "Security Analyst", "Analyst@123", "analyst"),
    ("viewer", "Read-only Auditor", "Viewer@123", "viewer"),
]
DEMO_ANALYSTS = [("m.haddad", "Maya Haddad"), ("s.costa", "Samuel Costa"), ("r.novak", "Rania Novak"),
                 ("l.okafor", "Leo Okafor")]


def create_app(config_object=Config, **overrides) -> Flask:
    app = Flask(__name__, instance_relative_config=False)
    app.config.from_object(config_object)
    app.config.update(overrides)
    app.config.setdefault("DEFAULT_PASSWORDS", {**{u: p for u, _n, p, _r in DEFAULT_USERS},
                                                **{u: "Analyst@123" for u, _n in DEMO_ANALYSTS}})
    if not app.config.get("SECRET_KEY"):
        key_file = app.config.get("SECRET_KEY_FILE") or os.path.join(
            os.path.dirname(os.path.abspath(app.config["DATABASE"])), "secret_key")
        app.config["SECRET_KEY"] = security.load_secret_key(key_file)

    database.init_app(app)
    security.init_app(app)
    register_blueprints(app)
    register_template_helpers(app)
    register_error_handlers(app)
    register_cli(app)
    if not app.config.get("TESTING") and app.config.get("CACHE_BACKGROUND", True):
        from core import analytics
        database.warm_cache(app, analytics.CACHED)    # no first visitor waits for the analytics
    return app


def register_blueprints(app: Flask) -> None:
    from routes.admin import bp as admin_bp
    from routes.assets import bp as assets_bp
    from routes.auth import bp as auth_bp
    from routes.dashboard import bp as dashboard_bp
    from routes.findings import bp as findings_bp
    from routes.imports import bp as imports_bp
    from routes.intel import bp as intel_bp
    from routes.notifications import bp as notifications_bp
    from routes.profile import bp as profile_bp
    from routes.remediation import bp as remediation_bp
    from routes.reports import bp as reports_bp
    from routes.saved import bp as saved_bp
    from routes.help import bp as help_bp
    from routes.vulnerabilities import bp as vulns_bp

    for bp in (auth_bp, dashboard_bp, assets_bp, findings_bp, vulns_bp, remediation_bp,
               imports_bp, intel_bp, reports_bp, admin_bp, profile_bp, saved_bp, notifications_bp, help_bp):
        app.register_blueprint(bp)


def register_template_helpers(app: Flask) -> None:
    def priority_tips() -> dict:
        """P1..P4 -> 'P1 · Critical: risk score ≥ 75, fix within 7 days', from the risk model's
        current bands and SLAs (read once per request)."""
        if "prio_tips" not in g:
            from core.risk_engine import load_model
            try:
                m = load_model(database.get_db())
                bands, sla = m.bands, m.sla
            except Exception:                    # noqa: BLE001 - a tooltip never breaks a page
                from core.risk_engine import DEFAULT_BANDS as bands, DEFAULT_SLA_DAYS as sla
            n = lambda v: f"{float(v):g}"         # noqa: E731
            rng = {"P1": f"risk score ≥ {n(bands['P1'])}",
                   "P2": f"risk score {n(bands['P2'])} to below {n(bands['P1'])}",
                   "P3": f"risk score {n(bands['P3'])} to below {n(bands['P2'])}",
                   "P4": f"risk score below {n(bands['P3'])}"}
            g.prio_tips = {p: f"{p} · {PRIORITY_LABELS[p]}: {rng[p]}, fix within {sla[p]} days" for p in rng}
        return g.prio_tips

    def notif_unread() -> int:
        """Unread notifications of the signed-in user (reminders refreshed at most once a minute)."""
        if not g.get("user"):
            return 0
        from core import notifications
        try:
            conn = database.get_db()
            notifications.refresh(conn, g.user)
            return notifications.unread(conn, g.user["username"])
        except Exception:                        # noqa: BLE001 - the bell never breaks a page
            app.logger.exception("notification count failed")
            return 0

    def priority_tip(p) -> str:
        return priority_tips().get(p, "")

    @app.context_processor
    def inject_globals():
        return {
            "APP_NAME": app.config["APP_NAME"],
            "APP_TAGLINE": app.config["APP_TAGLINE"],
            "CRITICALITY_LABELS": CRITICALITY_LABELS,
            "PRIORITY_LABELS": PRIORITY_LABELS,
            "REF": ref,
            "csp_nonce": g.get("csp_nonce", ""),
            "today": reference_date(),
            "data_as_of": frozen_as_of(),
            "now": timeutil.local_now(),
            "TZ_LABEL": timeutil.tz_label(),
            "overlap_text": overlap_text,
            "cache_time": database.cache_time,
            "search_help": search.help_rows,
            "prio_tip": priority_tip,
            "notif_unread": notif_unread,
            "prio_tips": priority_tips,
            "saved_filters": saved_filters,
            "nav_counts": nav_counts() if g.get("user") else {},
        }

    def reference_date():
        """The date overdue and SLA are measured against (database.today)."""
        try:
            return database.today(database.get_db())
        except Exception:                                   # noqa: BLE001 - e.g. error pages
            return timeutil.local_today()

    def frozen_as_of():
        """The seed date the figures are read as of, or None when the real date is used."""
        try:
            return database.frozen_date(database.get_db())
        except Exception:                                   # noqa: BLE001
            return None

    def nav_counts():
        """Small counters shown in the sidebar (cached until the data changes)."""
        def compute(db):
            return {
                "p1": db.execute("SELECT COUNT(*) FROM findings WHERE priority = 'P1' AND status != 'Closed'").fetchone()[0],
                "verify": db.execute("SELECT COUNT(*) FROM findings WHERE status IN ('Fixed', 'Retest')").fetchone()[0],
                "pending_users": db.execute("SELECT COUNT(*) FROM users WHERE status = 'pending'").fetchone()[0],
            }
        counts = dict(database.cached("nav", compute))
        db = database.get_db()      # tiny tables: always current, no cache
        counts["exceptions"] = db.execute("SELECT COUNT(*) FROM risk_exceptions WHERE status = 'Pending'").fetchone()[0]
        return counts

    @app.before_request
    def _expire_exceptions():
        """End expired risk acceptances (at most once every ten minutes per process)."""
        import time
        if app.config.get("TESTING") or time.monotonic() - _expiry_check["at"] < 600:
            return
        _expiry_check["at"] = time.monotonic()
        from core.exceptions import expire_due
        try:
            from datetime import date
            expire_due(database.get_db(), date.fromisoformat(database.today(database.get_db())))
        except Exception:      # never block a page because of housekeeping
            app.logger.exception("risk acceptance expiry check failed")

    _expiry_check = {"at": -1e9}

    @app.template_filter("date")
    def format_date(value, fmt="%d %b %Y"):
        """Calendar date. Timestamps (UTC) are converted to the local zone first;
        date-only values (due dates, publication dates) are shown as stored."""
        if not value:
            return "—"
        dt = timeutil.to_local(value) if timeutil.has_time(value) else timeutil.parse_utc(value)
        return dt.strftime(fmt) if dt else value

    @app.template_filter("datetime")
    def format_datetime(value):
        """Date and time in the local zone, e.g. 06 Dec 2026, 14:05."""
        if not value:
            return "—"
        if not timeutil.has_time(value):
            return format_date(value)
        dt = timeutil.to_local(value)
        return dt.strftime("%d %b %Y, %H:%M") if dt else value

    @app.template_filter("cwe_label")
    def cwe_label(cwe):
        """CWE-79 -> 'Cross-site Scripting' (short name from the MITRE CWE list)."""
        from core.enrichment import cwe_names, cwe_short
        return cwe_short(cwe_names(app.config["DATA_DIR"]).get(cwe or ""))

    @app.template_filter("slug")
    def slug(value):
        return "".join(c if c.isalnum() else "-" for c in str(value or "").lower()).strip("-")

    @app.template_filter("fref")
    def finding_ref(value):
        """Display reference of a finding: 93 -> VLN-000093."""
        return f"VLN-{int(value):06d}"

    @app.template_filter("num")
    def number(value, digits=0):
        try:
            return f"{float(value):,.{digits}f}"
        except (TypeError, ValueError):
            return "—"

    @app.template_filter("prio")
    def prio(score):
        """Priority band for a score (used to colour asset max-risk bars)."""
        from core.risk_engine import DEFAULT_BANDS, score_to_priority
        return score_to_priority(float(score or 0), DEFAULT_BANDS)


def register_error_handlers(app: Flask) -> None:
    for code, title, text in [
        (400, "Bad request", "The request could not be processed."),
        (403, "Access denied", "Your role does not allow this action."),
        (404, "Not found", "The page or record you requested does not exist."),
        (413, "File too large", "Uploads are limited to 16 MB."),
        (500, "Server error", "Something went wrong. The error has been logged."),
    ]:
        def handler(_err, code=code, title=title, text=text):
            return render_template("errors/error.html", code=code, title=title, text=text), code
        app.register_error_handler(code, handler)


# ---- CLI ----------------------------------------------------------------------
def bootstrap(conn) -> None:
    """Default users and risk-model settings (only inserted if missing)."""
    for username, name, password, role in DEFAULT_USERS:
        if not conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            security.create_user(conn, username, name, password, role)
    for username, name in DEMO_ANALYSTS:
        if not conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            security.create_user(conn, username, name, "Analyst@123", "analyst")
    if not conn.execute("SELECT 1 FROM settings WHERE key = 'budget_severity'").fetchone():
        save_model(conn, Model())
    conn.commit()


def register_cli(app: Flask) -> None:
    @app.cli.command("init-db")
    @click.option("--reset", is_flag=True, help="Delete the existing database first.")
    def init_db(reset):
        path = app.config["DATABASE"]
        if reset and os.path.exists(path):
            os.remove(path)
        conn = database.connect(path)
        database.init_schema(conn)
        bootstrap(conn)
        conn.close()
        click.echo(f"Database ready: {path}")

    @app.cli.command("seed-demo")
    @click.option("--as-of", "as_of", metavar="YYYY-MM-DD", default=None,
                  help="Reference date of the dataset (default: SEED_AS_OF in config.py).")
    def seed_demo(as_of):
        """Regenerate the synthetic dataset as of a fixed date and load it (same data on every run)."""
        from datetime import datetime as _dt
        from scripts import generate_dataset
        from scripts.seed_demo import seed
        as_of = as_of or app.config["SEED_AS_OF"]
        try:
            _dt.strptime(as_of, "%Y-%m-%d")
        except ValueError:
            raise click.BadParameter("use the form YYYY-MM-DD", param_hint="--as-of")
        click.echo(f"Generating dataset as of {as_of} (10,000 assets, 5,000 vulnerabilities, 500,000 findings)...")
        generate_dataset.main(as_of)
        path = app.config["DATABASE"]
        for suffix in ("", "-wal", "-shm"):
            if os.path.exists(path + suffix):
                os.remove(path + suffix)
        click.echo("Building the database and simulating a year of remediation (about a minute)...")
        conn = database.connect(path)
        database.init_schema(conn)
        bootstrap(conn)
        summary = seed(conn, app.config, as_of)
        conn.close()
        click.echo(summary)

    @app.cli.command("create-user")
    @click.argument("username")
    @click.option("--name", default="New User")
    @click.option("--role", type=click.Choice(["admin", "analyst", "viewer"]), default="analyst")
    @click.password_option()
    def create_user_cmd(username, name, role, password):
        conn = database.connect(app.config["DATABASE"])
        security.create_user(conn, username, name, password, role)
        conn.close()
        click.echo(f"User '{username}' created with role {role}.")

    @app.cli.command("recalc")
    def recalc():
        from core.risk_engine import recalculate_all
        conn = database.connect(app.config["DATABASE"])
        n = recalculate_all(conn)
        database.bump_data_version(conn)
        conn.commit()
        click.echo(f"Rescored {n:,} findings.")
        conn.close()

    @app.cli.command("sync-intel")
    @click.option("--offline", is_flag=True, help="Use the snapshots in /data only.")
    def sync_intel(offline):
        from core.enrichment import check_nvd_updates, enrich_nvd, refresh_epss, sync_kev
        conn = database.connect(app.config["DATABASE"])
        online = not offline and app.config.get("FEEDS_ONLINE", True)
        with app.app_context():
            for label, run in (("KEV ", lambda: sync_kev(conn, app.config, online=online)),
                               ("EPSS", lambda: refresh_epss(conn, app.config, online=online)),
                               ("NVD changes", lambda: check_nvd_updates(conn, app.config, online=online)),
                               ("NVD pending", lambda: enrich_nvd(conn, app.config, online=online, limit=50))):
                click.echo(f"{label}: {run()['result']}")
        conn.close()


app = create_app()

def serve(host: str | None = None, port: int | None = None) -> None:
    """Run VulnSight on Waitress, a production WSGI server (python app.py / run.bat).
    For development with automatic reload use: flask --app app run --debug"""
    import logging
    from waitress import create_server
    host = host or os.environ.get("HOST", "127.0.0.1")
    port = port or int(os.environ.get("PORT", 5000))
    # make sure the defaults exist so the app is usable on first start
    with app.app_context():
        c = database.connect(app.config["DATABASE"])
        bootstrap(c)
        c.close()
    logging.basicConfig(level=logging.WARNING)          # Waitress warnings (e.g. a full queue) still show
    server = create_server(app, host=host, port=port, threads=int(os.environ.get("WAITRESS_THREADS", 8)),
                           ident="VulnSight")
    shown = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    print(f"VulnSight is running on Waitress. Open http://{shown}:{port} in your browser (Ctrl+C to stop).",
          flush=True)
    try:
        server.run()
    except KeyboardInterrupt:
        print("VulnSight stopped.")


if __name__ == "__main__":
    serve()
