"""routes - Flask blueprints (one per functional area). Each maps URLs to views."""
import csv
import io
import json
import zipfile
from math import ceil

from flask import Response, abort, current_app, request

from core.database import connect


class Sort:
    """Sortable table columns, read from ?sort=<key>&dir=asc|desc (or a prefixed pair).

    columns maps a key to (SQL expression, default direction[, nullable]). Clicking a header
    sorts by that column in its default direction; clicking it again flips it.
    The SQL is built only from the whitelisted expressions, never from the URL."""

    def __init__(self, columns: dict, default: str, tiebreak: str = "id", prefix: str = "", args=None):
        args = request.args if args is None else args
        self.param, self.dir_param = prefix + "sort", prefix + "dir"
        self.columns = columns
        self.defaults = {k: v[1] for k, v in columns.items()}
        key = args.get(self.param)
        self.key = key if key in columns else default
        direction = args.get(self.dir_param)
        self.dir = direction if direction in ("asc", "desc") else self.defaults[self.key]
        self.explicit = key in columns
        spec = columns[self.key]
        order = self.dir.upper()
        # SQLite puts NULLs first in ascending order; for nullable columns (third item True)
        # keep them last. Not added otherwise, because it stops SQLite from using an index.
        nulls = " NULLS LAST" if len(spec) > 2 and spec[2] and self.dir == "asc" else ""
        parts = [f"{e.strip()} {order}{nulls}" for e in spec[0].split(",")]
        if tiebreak:
            parts.append(f"{tiebreak} {order}")
        self.sql = ", ".join(parts)

    def next_dir(self, key: str) -> str:
        """Direction a click on `key` should request."""
        if key == self.key:
            return "asc" if self.dir == "desc" else "desc"
        return self.defaults.get(key, "asc")


def paginate(conn, select_sql: str, count_sql: str, params: list, per_page: int):
    """
    Run `select_sql` with LIMIT/OFFSET for the current ?page=.
    `count_sql` is a cheaper COUNT(*) query with the same filters (no joins),
    which matters when the table holds 500,000 rows.
    """
    page = max(1, request.args.get("page", 1, type=int))
    total = conn.execute(count_sql, params).fetchone()[0]
    pages = max(1, ceil(total / per_page))
    page = min(page, pages)
    rows = conn.execute(f"{select_sql} LIMIT ? OFFSET ?", [*params, per_page, (page - 1) * per_page]).fetchall()
    return rows, {"page": page, "pages": pages, "total": total, "per_page": per_page,
                  "first": (page - 1) * per_page + 1 if total else 0, "last": min(page * per_page, total)}


def safe_cell(value):
    """Stop CSV/formula injection when the file is opened in Excel."""
    s = "" if value is None else str(value)
    return "'" + s if s[:1] in ("=", "+", "-", "@") else value


def stream_query(sql: str, params=()):
    """Rows of `sql`, read lazily from a dedicated connection.

    A streamed response is sent after the view returns, when the request's own
    connection (g.db) has already been closed, so the generator opens and closes
    its own connection. Using the request connection here fails with
    "Cannot operate on a closed database" part-way through the download."""
    path = current_app.config["DATABASE"]

    def rows():
        conn = connect(path)
        try:
            cur = conn.execute(sql, list(params))
            while True:
                batch = cur.fetchmany(2000)
                if not batch:
                    break
                yield from batch
        finally:
            conn.close()
    return rows()


CHUNK = 64 * 1024   # bytes per streamed chunk: few large writes are much faster than one per row


def json_response(filename: str, header: list, rows) -> Response:
    """Stream a JSON array of objects."""
    def generate():
        parts, size, first = ["["], 1, True
        for r in rows:
            item = ("" if first else ",") + json.dumps(dict(zip(header, r)), default=str)
            first = False
            parts.append(item)
            size += len(item)
            if size >= CHUNK:
                yield "".join(parts)
                parts, size = [], 0
        parts.append("]")
        yield "".join(parts)
    return Response(generate(), mimetype="application/json",
                    headers={"Content-Disposition": f"attachment; filename={filename}"})


def export_response(fmt: str, name: str, header: list, sql: str, params=()) -> Response:
    """CSV or JSON download of a query, streamed from its own connection."""
    if fmt == "csv":
        return csv_response(f"{name}.csv", header, stream_query(sql, params))
    if fmt == "json":
        return json_response(f"{name}.json", header, stream_query(sql, params))
    abort(404)


def csv_response(filename: str, header: list, rows) -> Response:
    """Stream a (possibly very large) CSV download in chunks."""
    def generate():
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(header)
        for r in rows:
            w.writerow([safe_cell(v) for v in r])
            if buf.tell() >= CHUNK:
                yield buf.getvalue()
                buf.seek(0)
                buf.truncate()
        yield buf.getvalue()
    return Response(generate(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={filename}"})


def page_query(q: str, scope: str):
    """The parsed search of one page, with its errors and ignored fields, for the result note."""
    from core import search
    query = search.parse(q, search.SCOPES[scope])
    search.conditions(query, scope)
    return query


class _Pipe(io.RawIOBase):
    """Write-only, non-seekable buffer that a ZipFile writes into while the response reads from it."""
    def __init__(self):
        self.chunks, self.size = [], 0

    def writable(self):
        return True

    def write(self, b):
        self.chunks.append(bytes(b))
        self.size += len(b)
        return len(b)

    def take(self) -> bytes:
        out, self.chunks, self.size = b"".join(self.chunks), [], 0
        return out


def zip_csv_response(filename: str, tables: list, readme: str = "") -> Response:
    """Stream a ZIP of CSV files. tables: [(name.csv, sql)]. Each table is read from a dedicated
    connection in batches and compressed on the fly, so the full 500,000-finding dataset never
    sits in memory and the download starts at once."""
    path = current_app.config["DATABASE"]

    def generate():
        pipe = _Pipe()
        conn = connect(path)
        try:
            with zipfile.ZipFile(pipe, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
                if readme:
                    zf.writestr("README.txt", readme)
                for name, sql in tables:
                    with zf.open(name, "w", force_zip64=True) as raw:
                        text = io.TextIOWrapper(raw, encoding="utf-8", newline="")
                        w = csv.writer(text)
                        cur = conn.execute(sql)
                        w.writerow([d[0] for d in cur.description])
                        while True:
                            batch = cur.fetchmany(2000)
                            if not batch:
                                break
                            w.writerows([safe_cell(v) for v in r] for r in batch)
                            if pipe.size >= CHUNK:
                                yield pipe.take()
                        text.flush()
                        text.detach()
                    yield pipe.take()
            yield pipe.take()
        finally:
            conn.close()
    return Response(generate(), mimetype="application/zip",
                    headers={"Content-Disposition": f"attachment; filename={filename}"})
