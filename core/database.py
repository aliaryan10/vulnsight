"""
core/database.py - SQLite connection handling and small query helpers.

One connection is opened per HTTP request (stored on Flask's `g` object) and
closed automatically when the request ends. All queries use parameter
placeholders (?) so user input can never be interpreted as SQL (prevents SQL
injection).
"""
import json
import os
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from flask import current_app, g, has_app_context

SCHEMA_FILE = os.path.join(os.path.dirname(__file__), "schema.sql")


def now_iso() -> str:
    """Current UTC time as 'YYYY-MM-DD HH:MM:SS' (the format SQLite uses)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def connect(path: str) -> sqlite3.Connection:
    """Open a connection with rows returned as dict-like objects."""
    conn = sqlite3.connect(path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")       # readers never block the writer
    conn.execute("PRAGMA cache_size = -64000")      # 64 MB page cache for 500k findings
    conn.execute("PRAGMA temp_store = MEMORY")
    refresh_reference_date(conn)
    return conn


# ---- Reference date ("today") ----------------------------------------------------------------
# Overdue, SLA, due-soon, notifications and "as of" labels are measured against a reference
# date, available in SQL as vs_today() ('YYYY-MM-DD'). It is the real date in the display time
# zone, except that a database built by the seed script (settings.data_as_of) is read as of
# its seed date while FREEZE_TODAY_TO_SEED is on, so its figures are the same on any day.
# Event times (imports, sign-ins, comments, audit) always use the real clock (now_iso).
DATASET_AS_OF = "data_as_of"        # written by scripts/seed_demo.py


def frozen_date(conn) -> str | None:
    """The seed date the data is read as of, or None when the real date is used."""
    from .timeutil import _setting
    if not _setting("FREEZE_TODAY_TO_SEED"):
        return None
    try:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (DATASET_AS_OF,)).fetchone()
    except sqlite3.OperationalError:               # schema not created yet
        return None
    return row[0][:10] if row and row[0] else None


def refresh_reference_date(conn) -> str:
    """(Re)define vs_today() on this connection; call after the seed date changes."""
    from .timeutil import local_today
    ref = frozen_date(conn) or local_today()
    conn.create_function("vs_today", 0, lambda: ref, deterministic=True)
    return ref


def today(conn=None) -> str:
    """The reference date ('YYYY-MM-DD') of this connection."""
    return (conn or get_db()).execute("SELECT vs_today()").fetchone()[0]


def get_db() -> sqlite3.Connection:
    """Return the connection for the current request, creating it if needed."""
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE"])
    return g.db


def close_db(_exc=None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_schema(conn: sqlite3.Connection) -> None:
    """Create all tables (safe to run more than once)."""
    with open(SCHEMA_FILE, encoding="utf-8") as fh:
        conn.executescript(fh.read())
    _migrate(conn)
    conn.commit()


# Columns added after the first release: (table, column, type). Added in place so an existing
# database keeps its data.
MIGRATIONS = [("assets", "last_discovered", "TEXT"),
              ("findings", "review_flag", "TEXT"),
              ("findings", "review_scan_id", "INTEGER REFERENCES scans(id) ON DELETE SET NULL"),
              ("findings", "review_since", "TEXT"),
              ("scans", "records_review", "INTEGER NOT NULL DEFAULT 0"),
              # two-factor sign-in (core/totp.py) and persistent lock-out
              ("users", "totp_secret", "TEXT"),
              ("users", "totp_enabled", "INTEGER NOT NULL DEFAULT 0"),
              ("users", "totp_last_step", "INTEGER"),
              ("users", "totp_enabled_at", "TEXT"),
              ("users", "failed_logins", "INTEGER NOT NULL DEFAULT 0"),
              ("users", "locked_until", "TEXT"),
              ("users", "password_changed_at", "TEXT"),
              # risk acceptance: set while an approved exception is in force
              ("findings", "exception_id", "INTEGER"),
              ("findings", "exception_until", "TEXT"),
              # NVD: lastModified of the record applied, and whether the CVSS score is NIST's or the CNA's
              ("vulnerabilities", "nvd_modified", "TEXT"),
              ("vulnerabilities", "cvss_origin", "TEXT"),
              # the named person responsible (a username), next to the remediation team in assigned_to
              ("findings", "assignee", "TEXT")]


def _migrate(conn: sqlite3.Connection) -> None:
    for table, column, ctype in MIGRATIONS:
        cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        if column not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ctype}")
    _rename_synthetic_source(conn)
    _rename_non_cve_prefix(conn)
    if (not conn.execute("SELECT 1 FROM scan_assets LIMIT 1").fetchone()
            and conn.execute("SELECT 1 FROM scans LIMIT 1").fetchone()):
        backfill_scan_assets(conn)
    # created here, not in schema.sql, because the column may only just have been added
    conn.execute("CREATE INDEX IF NOT EXISTS idx_f_review ON findings(review_flag) WHERE review_flag IS NOT NULL")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_f_exception ON findings(exception_id) WHERE exception_id IS NOT NULL")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_f_assignee ON findings(assignee, due_date) WHERE assignee IS NOT NULL")
    _analyze_new_indexes(conn)


GENERATED_SCAN_SOURCE = "Scheduled scan"     # estate-wide scans of the generated dataset


def backfill_scan_assets(conn: sqlite3.Connection) -> None:
    """Fill scan_assets for scans loaded before it existed.

    A generated scheduled scan covers the whole estate, so it holds every finding present at its
    time (first seen, not yet closed). An imported scan holds the findings it first reported,
    re-detected (last seen at its time), verified or flagged as not re-detected."""
    present = ("datetime(f.first_seen) <= datetime(s.imported_at) AND "
               "(f.closed_at IS NULL OR datetime(f.closed_at) > datetime(s.imported_at))")
    conn.execute(f"""INSERT OR IGNORE INTO scan_assets (scan_id, asset_id, findings)
                     SELECT s.id, f.asset_id, COUNT(*) FROM scans s JOIN findings f ON {present}
                      WHERE s.source = ? GROUP BY s.id, f.asset_id""", (GENERATED_SCAN_SOURCE,))
    conn.execute("""INSERT OR IGNORE INTO scan_assets (scan_id, asset_id, findings)
                    SELECT scan_id, asset_id, COUNT(DISTINCT fid) FROM (
                        SELECT f.scan_id, f.asset_id, f.id AS fid FROM findings f
                          JOIN scans s ON s.id = f.scan_id AND s.source <> :g
                        UNION ALL SELECT f.review_scan_id, f.asset_id, f.id FROM findings f
                         WHERE f.review_scan_id IS NOT NULL
                        UNION ALL SELECT r.scan_id, f.asset_id, f.id FROM reassessments r
                          JOIN findings f ON f.id = r.finding_id
                          JOIN scans s ON s.id = r.scan_id AND s.source <> :g
                        UNION ALL SELECT s.id, f.asset_id, f.id FROM scans s
                          JOIN findings f ON f.last_seen = s.imported_at
                         WHERE s.source <> :g)
                     WHERE scan_id IS NOT NULL GROUP BY scan_id, asset_id""", {"g": GENERATED_SCAN_SOURCE})


def _analyze_new_indexes(conn: sqlite3.Connection) -> None:
    """Without statistics SQLite may pick a poor index for the 500,000 findings (seconds instead
    of milliseconds), so gather them once for any index that has none yet."""
    try:
        have = {r[0] for r in conn.execute("SELECT DISTINCT idx FROM sqlite_stat1")}
    except sqlite3.OperationalError:          # never analysed
        have = set()
    if not conn.execute("SELECT 1 FROM findings LIMIT 1").fetchone():
        return
    missing = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'index' "
                                          "AND tbl_name IN ('findings', 'reassessments') AND sql IS NOT NULL") if r[0] not in have]
    if missing:
        conn.commit()
        conn.execute("ANALYZE")


def _rename_non_cve_prefix(conn: sqlite3.Connection) -> None:
    """Non-CVE references were numbered SYN-YYYY-NNNNN; they are now VSA-YYYY-NNNNN (VulnSight
    Advisory). Renamed in place once; the cached analytics are invalidated so no old reference shows."""
    cur = conn.execute("UPDATE vulnerabilities SET vuln_ref = 'VSA-' || substr(vuln_ref, 5) WHERE vuln_ref LIKE 'SYN-%'")
    if cur.rowcount:
        conn.execute("DELETE FROM analytics_cache")
        bump_data_version(conn)
        conn.commit()


def _rename_synthetic_source(conn: sqlite3.Connection) -> None:
    """Before version 2.1, vulnerabilities without a CVE had source 'Synthetic'. The value is now
    'Non-CVE'. The CHECK constraint lives in the table definition, so the table is rebuilt once."""
    ddl = conn.execute("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'vulnerabilities'").fetchone()[0]
    if "'Synthetic'" not in ddl:
        return
    with open(SCHEMA_FILE, encoding="utf-8") as fh:
        schema = fh.read()
    start = schema.index("CREATE TABLE IF NOT EXISTS vulnerabilities")
    create = schema[start:schema.index(");", start) + 2]
    create = create.replace("IF NOT EXISTS vulnerabilities", "vulnerabilities_new")
    old_cols = [r[1] for r in conn.execute("PRAGMA table_info(vulnerabilities)")]
    conn.commit()
    conn.execute("PRAGMA foreign_keys = OFF")
    try:
        conn.execute(create)
        new_cols = [r[1] for r in conn.execute("PRAGMA table_info(vulnerabilities_new)")]
        cols = [c for c in old_cols if c in new_cols]
        select = ", ".join("CASE source WHEN 'Synthetic' THEN 'Non-CVE' ELSE source END" if c == "source" else c
                           for c in cols)
        conn.execute(f"INSERT INTO vulnerabilities_new ({', '.join(cols)}) SELECT {select} FROM vulnerabilities")
        conn.execute("DROP TABLE vulnerabilities")
        conn.execute("ALTER TABLE vulnerabilities_new RENAME TO vulnerabilities")
        conn.executescript(schema)          # recreates the indexes dropped with the old table
        conn.commit()
    finally:
        conn.execute("PRAGMA foreign_keys = ON")


# ---- Query helpers ------------------------------------------------------------
def query_all(sql: str, params=()) -> list[sqlite3.Row]:
    return get_db().execute(sql, params).fetchall()


def query_one(sql: str, params=()):
    return get_db().execute(sql, params).fetchone()


def scalar(sql: str, params=(), default=0):
    row = get_db().execute(sql, params).fetchone()
    return default if row is None or row[0] is None else row[0]


def execute(sql: str, params=()) -> int:
    """Run an INSERT/UPDATE/DELETE, commit, and return the new row id."""
    db = get_db()
    cur = db.execute(sql, params)
    db.commit()
    return cur.lastrowid


# ---- Settings (key/value table) ---------------------------------------------
def get_setting(key: str, default=None, conn=None):
    conn = conn or get_db()
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(key: str, value, conn=None) -> None:
    conn = conn or get_db()
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, str(value)),
    )
    conn.commit()


# ---- Data version + analytics cache -----------------------------------------
# Aggregating 500,000 findings for every dashboard view would be slow, so
# results are cached in `analytics_cache`. Any write that changes findings,
# assets or intelligence calls bump_data_version(), which invalidates the cache.
def data_version(conn=None) -> int:
    return int(get_setting("data_version", 0, conn))


def cache_version(conn=None) -> str:
    """Cached figures are valid for one data version on one reference date (overdue, SLA and
    30-day figures change at midnight when the real date is used)."""
    conn = conn or get_db()
    return f"{data_version(conn)}@{today(conn)}"


def bump_data_version(conn=None) -> None:
    conn = conn or get_db()
    conn.execute("INSERT INTO settings (key, value) VALUES ('data_version', '1') ON CONFLICT(key) "
                 "DO UPDATE SET value = CAST(value AS INTEGER) + 1")


_refresh_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="cache-refresh")
_refreshing: set = set()
_refresh_lock = threading.Lock()
_worker = threading.local()


def _store(conn, key, version, value):
    conn.execute("INSERT OR REPLACE INTO analytics_cache (key, version, payload) VALUES (?, ?, ?)",
                 (key, version, json.dumps(value, default=_jsonable)))
    conn.commit()


def _background_refresh_allowed() -> bool:
    return (has_app_context() and not getattr(_worker, "active", False)
            and not current_app.config.get("TESTING") and current_app.config.get("CACHE_BACKGROUND", True))


def _refresh_later(key: str, compute) -> None:
    """Recompute one cache entry in the background (one worker, each key queued once)."""
    with _refresh_lock:
        if key in _refreshing:
            return
        _refreshing.add(key)
    app = current_app._get_current_object()

    def run():
        _worker.active = True
        try:
            with app.app_context():                   # the reference date depends on app config
                conn = connect(app.config["DATABASE"])
                try:
                    version = cache_version(conn)     # read first: a change during compute stays stale
                    _store(conn, key, version, compute(conn))
                finally:
                    conn.close()
        except Exception:                             # noqa: BLE001 - the stale figures stay in place
            app.logger.exception("cache refresh %s failed", key)
        finally:
            _worker.active = False
            with _refresh_lock:
                _refreshing.discard(key)
    _refresh_pool.submit(run)


def cached(key: str, compute, conn=None, stale_ok: bool = True):
    """Return compute(conn) from the cache if the data has not changed since.

    After a change (status update, import, ...) the heavy analytics take seconds to recompute
    on 500,000 findings. With stale_ok the last figures are returned at once and the entry is
    recomputed in the background, so no page waits; the page shows when its figures were
    computed (cache_time). Under TESTING everything is computed synchronously."""
    conn = conn or get_db()
    version = cache_version(conn)
    row = conn.execute("SELECT version, payload FROM analytics_cache WHERE key = ?", (key,)).fetchone()
    if row and row["version"] == version:
        return json.loads(row["payload"])
    if row and stale_ok and _background_refresh_allowed():
        _refresh_later(key, compute)
        return json.loads(row["payload"])
    value = compute(conn)
    _store(conn, key, version, value)
    return json.loads(json.dumps(value, default=_jsonable))


def cache_time(key: str, conn=None):
    """When the cached entry was last computed (UTC), and whether a newer one is on its way."""
    conn = conn or get_db()
    row = conn.execute("SELECT version, created_at FROM analytics_cache WHERE key = ?", (key,)).fetchone()
    if not row:
        return None, False
    return row["created_at"], row["version"] != cache_version(conn)


def warm_cache(app, functions) -> None:
    """Fill missing or stale analytics in the background (called at start-up)."""
    def run():
        _worker.active = True
        try:
            with app.app_context():                   # the reference date depends on app config
                conn = connect(app.config["DATABASE"])
                try:
                    for fn in functions:
                        fn(conn)
                finally:
                    conn.close()
        except Exception:                             # noqa: BLE001
            app.logger.exception("cache warm-up failed")
        finally:
            _worker.active = False
    _refresh_pool.submit(run)


def _jsonable(o):
    if isinstance(o, sqlite3.Row):
        return dict(o)
    raise TypeError(type(o))


def init_app(app) -> None:
    """Register the teardown handler and make sure the database exists."""
    app.teardown_appcontext(close_db)
    os.makedirs(os.path.dirname(app.config["DATABASE"]), exist_ok=True)
    conn = connect(app.config["DATABASE"])
    init_schema(conn)
    conn.close()
