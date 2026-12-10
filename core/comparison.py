"""
comparison.py - Scan comparison for one asset (proposal Objective 7: before/after evidence).

A finding is counted as present in a scan taken at time T when

    first_seen <= T  and  (closed_at is empty  or  closed_at > T)

i.e. it had been detected and was not yet verified closed. A finding that a rescan stops
reporting is closed at that scan's time, so it counts in the earlier scan but not the later one.

Comparing scan A (before) with scan B (after):
    fixed       present in A, not in B   (gone / verified closed)
    still open  present in both
    review      present in both, but scan B did not report it: an open finding flagged
                "Not re-detected - needs review" by that rescan (possible scanner false negative)
    new         present in B, not in A

Risk before / after is the sum of current risk scores of the findings present in A / B.
"""
from __future__ import annotations

from .analytics import SEVERITY_SQL

GROUPS = [("fixed", "Fixed (gone)"), ("still", "Still open"), ("review", "Not re-detected – needs review"),
          ("new", "New")]
PRIORITIES = ["P1", "P2", "P3", "P4"]
SEVERITIES = ["Critical", "High", "Medium", "Low", "Info"]


def find_asset(conn, text: str):
    """Asset by id, tag, hostname or IP address."""
    text = (text or "").strip()
    if not text:
        return None
    if text.isdigit():
        row = conn.execute("SELECT * FROM assets WHERE id = ?", (int(text),)).fetchone()
        if row:
            return row
    return conn.execute("SELECT * FROM assets WHERE asset_tag = ? COLLATE NOCASE OR hostname = ? COLLATE NOCASE "
                        "OR ip_address = ? ORDER BY id LIMIT 1", (text, text, text)).fetchone()


def scans(conn) -> list:
    return conn.execute("SELECT id, name, scan_type, source, imported_at FROM scans "
                        "ORDER BY datetime(imported_at), id").fetchall()


def asset_scans(conn, asset_id: int) -> list:
    """The scans that reported findings for this asset, oldest first."""
    return conn.execute("SELECT s.id, s.name, s.scan_type, s.source, s.imported_at, sa.findings "
                        "FROM scan_assets sa JOIN scans s ON s.id = sa.scan_id "
                        "WHERE sa.asset_id = ? AND sa.findings > 0 "
                        "ORDER BY datetime(s.imported_at), s.id", (asset_id,)).fetchall()


def default_pair(scan_rows, asset_rows=None) -> tuple[int | None, int | None]:
    """Default scans to compare.

    For an asset (asset_rows = its scans with findings): B is its latest scan, A its most recent
    baseline scan before B, or else its earliest scan. Without an asset: the estate's first
    baseline against the latest scan."""
    if asset_rows:
        b = asset_rows[-1]
        earlier = asset_rows[:-1] or asset_rows
        a = next((s for s in reversed(earlier) if s["scan_type"] == "baseline"), earlier[0])
        return a["id"], b["id"]
    if not scan_rows:
        return None, None
    baseline = next((s for s in scan_rows if s["scan_type"] == "baseline"), scan_rows[0])
    return baseline["id"], scan_rows[-1]["id"]


def compare(conn, asset_id: int, scan_a: int, scan_b: int) -> dict:
    a = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_a,)).fetchone()
    b = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_b,)).fetchone()
    if a is None or b is None:
        raise ValueError("Unknown scan")
    swapped = False
    if (a["imported_at"], a["id"]) > (b["imported_at"], b["id"]):
        a, b, swapped = b, a, True
    present = ("(datetime(f.first_seen) <= datetime(:t) AND "
               "(f.closed_at IS NULL OR datetime(f.closed_at) > datetime(:t)))")
    severity = SEVERITY_SQL.replace("cvss_score", "f.cvss_score")
    sql = f"""SELECT f.id, v.vuln_ref, v.title, f.port, f.protocol, f.cvss_score, {severity} AS severity,
                     f.risk_score, f.priority, f.status, f.is_kev, f.first_seen, f.closed_at, f.review_scan_id,
                     {present.replace(':t', ':ta')} AS in_a, {present.replace(':t', ':tb')} AS in_b
                FROM findings f JOIN vulnerabilities v ON v.id = f.vuln_id
               WHERE f.asset_id = :asset AND datetime(f.first_seen) <= datetime(:tb)
               ORDER BY f.risk_score DESC, f.id"""
    rows = conn.execute(sql, {"asset": asset_id, "ta": a["imported_at"], "tb": b["imported_at"]}).fetchall()
    out = {key: [] for key, _ in GROUPS}
    for r in rows:
        if r["in_a"] and not r["in_b"]:
            out["fixed"].append(r)
        elif r["in_a"] and r["in_b"]:
            out["review" if r["review_scan_id"] == b["id"] else "still"].append(r)
        elif r["in_b"]:
            out["new"].append(r)

    def counts(field, keys):
        table = {k: {g: 0 for g, _ in GROUPS} for k in keys}
        for g, _ in GROUPS:
            for r in out[g]:
                table.setdefault(r[field], {x: 0 for x, _ in GROUPS})[g] += 1
        for k, row in table.items():
            row["before"] = row["fixed"] + row["still"] + row["review"]
            row["after"] = row["still"] + row["review"] + row["new"]
        return table

    before = sum(r["risk_score"] for r in out["fixed"] + out["still"] + out["review"])
    after = sum(r["risk_score"] for r in out["still"] + out["review"] + out["new"])
    return {
        "scan_a": a, "scan_b": b, "swapped": swapped, "rows": out,
        "n": {g: len(out[g]) for g, _ in GROUPS},
        "n_before": len(out["fixed"]) + len(out["still"]) + len(out["review"]),
        "n_after": len(out["still"]) + len(out["review"]) + len(out["new"]),
        "by_priority": counts("priority", PRIORITIES), "by_severity": counts("severity", SEVERITIES),
        "risk_before": round(before, 1), "risk_after": round(after, 1),
        "risk_change_pct": round(100 * (after - before) / before, 1) if before else None,
    }


CSV_HEADER = ["group", "finding_id", "vuln_ref", "title", "port", "cvss_score", "severity", "priority",
              "risk_score", "in_kev", "status_now", "first_seen", "closed_at"]


def csv_rows(result: dict):
    labels = dict(GROUPS)
    for g, _ in GROUPS:
        for r in result["rows"][g]:
            yield [labels[g], f"VLN-{r['id']:06d}", r["vuln_ref"], r["title"], r["port"], r["cvss_score"],
                   r["severity"], r["priority"], r["risk_score"], r["is_kev"], r["status"], r["first_seen"],
                   r["closed_at"]]
