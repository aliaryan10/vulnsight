"""
core/jobs.py - Background jobs for the live intelligence feeds (NVD, FIRST EPSS, CISA KEV).

A feed request can take many seconds (EPSS alone is ~50 HTTP calls for the catalogue), so no
page ever waits for one. A sync button starts the job in a daemon thread with its own database
connection and returns at once; the Threat Intelligence page shows the job's state and the time
of the last successful update, read from the settings table:

    job_<name>_state     running | done | failed
    job_<name>_started   ISO time the run started
    job_<name>_finished  ISO time the run ended
    job_<name>_message   one-line result for the page

Only one run per job at a time. A run marked "running" for longer than STALE_MINUTES (the
process was stopped mid-run) no longer blocks a new one. Under TESTING jobs run inline so
results are deterministic.
"""
from __future__ import annotations

import threading
import traceback
from datetime import datetime, timedelta

from .database import connect, now_iso

STALE_MINUTES = 30
_lock = threading.Lock()
_running: set[str] = set()


def _put(conn, name: str, **values) -> None:
    for key, value in values.items():
        conn.execute("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET "
                     "value = excluded.value", (f"job_{name}_{key}", str(value)))
    conn.commit()


def status(conn, name: str) -> dict:
    rows = conn.execute("SELECT key, value FROM settings WHERE key LIKE ?", (f"job_{name}_%",)).fetchall()
    out = {r[0][len(f"job_{name}_"):]: r[1] for r in rows}
    out["running"] = out.get("state") == "running" and not _stale(out.get("started"))
    return out


def _stale(started: str | None) -> bool:
    try:
        return datetime.fromisoformat(started) < datetime.fromisoformat(now_iso()) - timedelta(minutes=STALE_MINUTES)
    except (TypeError, ValueError):
        return True


def _tell(conn, user, kind, title, body):
    if not user:
        return
    from .notifications import notify
    try:
        notify(conn, user, kind, title, "/intel/", body, key=f"{kind}:{now_iso()}:{title}")
        conn.commit()
    except Exception:          # noqa: BLE001 - a notification never fails the job
        conn.rollback()


def start(app, name: str, work, describe, user: str | None = None, label: str | None = None) -> bool:
    """Run work(conn) in the background. describe(result) gives the message shown afterwards.

    Returns False when the job is already running. The user who started it is notified
    (bell) when it finishes."""
    with _lock:
        if name in _running:
            return False
        conn = connect(app.config["DATABASE"])
        try:
            if status(conn, name)["running"]:
                return False
            _put(conn, name, state="running", started=now_iso(), message="Running…")
        finally:
            conn.close()
        _running.add(name)

    def run():
        conn = connect(app.config["DATABASE"])
        try:
            with app.app_context():
                result = work(conn)
            message = describe(result)
            _put(conn, name, state="done", finished=now_iso(), message=message)
            _tell(conn, user, "job_done", f"{label or name} refresh finished", message)
        except Exception as exc:    # noqa: BLE001 - recorded for the page, never raised in a thread
            conn.rollback()
            app.logger.error("job %s failed: %s", name, traceback.format_exc())
            _put(conn, name, state="failed", finished=now_iso(), message=f"Failed: {exc}")
            _tell(conn, user, "job_failed", f"{label or name} refresh failed", str(exc))
        finally:
            conn.close()
            with _lock:
                _running.discard(name)

    if app.config.get("JOBS_INLINE", app.config.get("TESTING")):
        run()
    else:
        threading.Thread(target=run, name=f"job-{name}", daemon=True).start()
    return True
