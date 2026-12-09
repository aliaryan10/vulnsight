"""routes - Flask blueprints (one per functional area). Each maps URLs to views."""
import csv
import io
import json
from math import ceil

from flask import Response, abort, current_app, request

from core.database import connect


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
