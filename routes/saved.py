"""routes/saved.py - Saved filters: a user names the current filter set of a list page to reuse it."""
from urllib.parse import parse_qsl, urlencode

from flask import Blueprint, abort, flash, g, redirect, request, url_for

from core.database import get_db, now_iso
from core.security import audit, login_required

bp = Blueprint("saved", __name__, url_prefix="/saved-filters")

PAGES = {"findings": "findings.index", "assets": "assets.index", "vulnerabilities": "vulns.index"}
LIMIT = 20          # per user and page
DROP = {"page", "csrf_token"}


def for_page(page: str):
    """The signed-in user's saved filters for one list page (template global)."""
    if not g.get("user") or page not in PAGES:
        return []
    return get_db().execute("SELECT id, name, query FROM saved_filters WHERE username = ? AND page = ? "
                            "ORDER BY name COLLATE NOCASE", (g.user["username"], page)).fetchall()


def clean_query(qs: str) -> str:
    return urlencode([(k, v) for k, v in parse_qsl(qs, keep_blank_values=False) if k not in DROP])


@bp.route("/<page>", methods=["POST"])
@login_required
def save(page):
    if page not in PAGES:
        abort(404)
    conn, user = get_db(), g.user["username"]
    name = " ".join(request.form.get("name", "").split())[:60]
    query = clean_query(request.form.get("query", ""))
    target = url_for(PAGES[page]) + (f"?{query}" if query else "")
    if not name:
        flash("Give the filter a name.", "warning")
    elif not query:
        flash("Set at least one filter before saving.", "warning")
    else:
        existing = conn.execute("SELECT id FROM saved_filters WHERE username = ? AND page = ? AND name = ?",
                                (user, page, name)).fetchone()
        count = conn.execute("SELECT COUNT(*) FROM saved_filters WHERE username = ? AND page = ?",
                             (user, page)).fetchone()[0]
        if existing:
            conn.execute("UPDATE saved_filters SET query = ?, created_at = ? WHERE id = ?", (query, now_iso(), existing[0]))
            flash(f"Saved filter “{name}” updated.", "success")
        elif count >= LIMIT:
            flash(f"You can keep up to {LIMIT} saved filters per page; delete one first.", "warning")
            return redirect(target)
        else:
            conn.execute("INSERT INTO saved_filters (username, page, name, query, created_at) VALUES (?, ?, ?, ?, ?)",
                         (user, page, name, query, now_iso()))
            flash(f"Filter saved as “{name}”.", "success")
        conn.commit()
        audit("FILTER_SAVE", f"{page}: {name}")
    return redirect(target)


@bp.route("/<int:filter_id>/delete", methods=["POST"])
@login_required
def delete(filter_id):
    conn = get_db()
    row = conn.execute("SELECT * FROM saved_filters WHERE id = ? AND username = ?",
                       (filter_id, g.user["username"])).fetchone()
    if row is None:
        abort(404)
    conn.execute("DELETE FROM saved_filters WHERE id = ?", (filter_id,))
    conn.commit()
    flash(f"Saved filter “{row['name']}” deleted.", "info")
    return redirect(url_for(PAGES[row["page"]]) + (f"?{row['query']}" if request.form.get("keep") else ""))
