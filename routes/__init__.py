"""routes - Flask blueprints (one per functional area). Each maps URLs to views."""
import csv
import io
from math import ceil

from flask import Response, request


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


def csv_response(filename: str, header: list, rows) -> Response:
    """Stream a (possibly very large) CSV download row by row."""
    def generate():
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(header)
        yield buf.getvalue()
        for r in rows:
            buf.seek(0)
            buf.truncate()
            w.writerow([safe_cell(v) for v in r])
            yield buf.getvalue()
    return Response(generate(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={filename}"})
