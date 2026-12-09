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
from datetime import datetime, timezone

from flask import current_app, g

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
    return conn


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
              ("scans", "records_review", "INTEGER NOT NULL DEFAULT 0")]


def _migrate(conn: sqlite3.Connection) -> None:
    for table, column, ctype in MIGRATIONS:
        cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        if column not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ctype}")
    _rename_synthetic_source(conn)
    # created here, not in schema.sql, because the column may only just have been added
    conn.execute("CREATE INDEX IF NOT EXISTS idx_f_review ON findings(review_flag) WHERE review_flag IS NOT NULL")
    _analyze_new_indexes(conn)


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
                                          "AND tbl_name = 'findings' AND sql IS NOT NULL") if r[0] not in have]
    if missing:
        conn.commit()
        conn.execute("ANALYZE")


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


def bump_data_version(conn=None) -> None:
    conn = conn or get_db()
    conn.execute("INSERT INTO settings (key, value) VALUES ('data_version', '1') ON CONFLICT(key) "
                 "DO UPDATE SET value = CAST(value AS INTEGER) + 1")


def cached(key: str, compute, conn=None):
    """Return compute(conn) from the cache if the data has not changed since."""
    conn = conn or get_db()
    version = data_version(conn)
    row = conn.execute("SELECT version, payload FROM analytics_cache WHERE key = ?", (key,)).fetchone()
    if row and row["version"] == version:
        return json.loads(row["payload"])
    value = compute(conn)
    conn.execute("INSERT OR REPLACE INTO analytics_cache (key, version, payload) VALUES (?, ?, ?)",
                 (key, version, json.dumps(value, default=_jsonable)))
    conn.commit()
    return json.loads(json.dumps(value, default=_jsonable))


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
