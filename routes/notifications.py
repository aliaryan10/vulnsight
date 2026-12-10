"""routes/notifications.py - The bell: list, open and dismiss notifications."""
from flask import Blueprint, g, jsonify, redirect, render_template, request, url_for

from core import notifications as notes
from core.database import get_db
from core.security import login_required

bp = Blueprint("notifications", __name__, url_prefix="/notifications")


@bp.route("/")
@login_required
def index():
    conn = get_db()
    notes.refresh(conn, g.user, force=True)
    rows = notes.recent(conn, g.user["username"], limit=200)
    return render_template("notifications/index.html", rows=rows, icons=notes.ICONS,
                           unread=notes.unread(conn, g.user["username"]))


@bp.route("/menu")
@login_required
def menu():
    """The bell's dropdown, loaded when it is opened."""
    conn = get_db()
    notes.refresh(conn, g.user)
    return render_template("notifications/_menu.html", rows=notes.recent(conn, g.user["username"]),
                           icons=notes.ICONS, unread=notes.unread(conn, g.user["username"]))


@bp.route("/count")
@login_required
def count():
    conn = get_db()
    notes.refresh(conn, g.user)
    return jsonify({"unread": notes.unread(conn, g.user["username"])})


@bp.route("/<int:note_id>/open")
@login_required
def open_note(note_id):
    """Mark one notification read and go where it points."""
    conn = get_db()
    row = conn.execute("SELECT link FROM notifications WHERE id = ? AND username = ?",
                       (note_id, g.user["username"])).fetchone()
    notes.mark_read(conn, g.user["username"], [note_id])
    link = row["link"] if row and row["link"] and row["link"].startswith("/") and not row["link"].startswith("//") else None
    return redirect(link or url_for("notifications.index"))


@bp.route("/read", methods=["POST"])
@login_required
def mark_read():
    conn = get_db()
    ids = [int(i) for i in request.form.getlist("ids") if i.isdigit()]
    n = notes.mark_read(conn, g.user["username"], ids or None)
    if request.accept_mimetypes.best == "application/json":
        return jsonify({"marked": n, "unread": notes.unread(conn, g.user["username"])})
    return redirect(request.form.get("next", "") if request.form.get("next", "").startswith("/")
                    and not request.form.get("next", "").startswith("//") else url_for("notifications.index"))
