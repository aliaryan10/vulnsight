"""routes/help.py - Built-in help: how to use VulnSight, on one page.

The variable parts are read from the system itself, so the page never disagrees with it:
priority bands and fix deadlines from the saved risk model, search fields from core/search.py,
feeds from the Threat Intelligence page and statuses from the workflow.
"""
from flask import Blueprint, current_app, render_template

from core import search
from core.database import get_db
from core.exceptions import MAX_DAYS
from core.risk_engine import PRIORITY_LABELS, load_model
from core.security import login_required
from core.workflow import REVIEW_LABEL, STATUSES
from routes.intel import FEEDS

bp = Blueprint("help", __name__)

# (page, search scope, endpoint) - the pages with a search box of their own
SEARCH_PAGES = [("Findings", "findings", "findings.index"), ("Assets", "assets", "assets.index"),
                ("Vulnerabilities", "vulnerabilities", "vulns.index"), ("Import Center · scan history", "scans", "imports.index")]

STATUS_HELP = {
    "Open": "Detected and waiting for someone to act on it.",
    "In Progress": "The responsible team is working on the fix.",
    "Fixed": "The team reports it fixed; it now waits for verification.",
    "Retest": "A retest has been requested (manual check or the next rescan).",
    "Closed": "Verified fixed, by a manual retest or because a rescan no longer reports it.",
}


@bp.route("/help")
@login_required
def index():
    model = load_model(get_db())
    bands, sla = model.bands, model.sla
    priorities = [
        ("P1", f"{bands['P1']:g} or higher", sla["P1"]),
        ("P2", f"{bands['P2']:g} to below {bands['P1']:g}", sla["P2"]),
        ("P3", f"{bands['P3']:g} to below {bands['P2']:g}", sla["P3"]),
        ("P4", f"below {bands['P3']:g}", sla["P4"]),
    ]
    search_pages = [(label, endpoint, search.help_rows(scope)) for label, scope, endpoint in SEARCH_PAGES]
    return render_template("help/index.html", priorities=priorities, labels=PRIORITY_LABELS,
                           statuses=[(s, STATUS_HELP[s]) for s in STATUSES], review_label=REVIEW_LABEL,
                           search_pages=search_pages, feeds=FEEDS, max_days=MAX_DAYS,
                           idle=current_app.config.get("IDLE_TIMEOUT_MINUTES", 30),
                           lockout=current_app.config.get("MAX_LOGIN_ATTEMPTS", 5),
                           issuer=current_app.config.get("TWO_FACTOR_ISSUER", "VulnSight"))
