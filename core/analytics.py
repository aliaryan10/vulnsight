"""
core/analytics.py - Security metrics for the dashboard and reports (FR6).

All metrics are computed with SQL aggregates (never by looping over 500,000
rows in Python) and the heavier ones are cached through database.cached(),
which is invalidated automatically whenever data changes.

Key metrics
  * Active findings / P1 / KEV / overdue (SLA breached) / evidence gaps
  * MTTR  - mean time to remediate  (first seen -> fixed)
  * MTTV  - mean time to verify     (fixed -> verified closed)
  * SLA compliance - % of remediated findings fixed on or before the due date
  * Risk reduction - share of all identified risk that has been removed
  * Baseline cohort before vs after (FR7 evidence)
  * CVSS-only vs contextual ranking comparison (evaluation of the model)
"""
from __future__ import annotations

from datetime import datetime, timedelta

from . import reference as ref
from .database import cached
from .database import today as db_today
from .workflow import STATUSES

ACTIVE = "status != 'Closed'"
PRIORITIES = ["P1", "P2", "P3", "P4"]
SEVERITIES = ["Critical", "High", "Medium", "Low", "Info"]
SEVERITY_SQL = ("CASE WHEN cvss_score >= 9 THEN 'Critical' WHEN cvss_score >= 7 THEN 'High' "
                "WHEN cvss_score >= 4 THEN 'Medium' WHEN cvss_score > 0 THEN 'Low' ELSE 'Info' END")
SEVERITY_TO_BAND = {"Critical": "P1", "High": "P2", "Medium": "P3", "Low": "P4", "Info": "P4"}


def _today(conn) -> str:
    """The reference date (database.today): the real date in the display time zone, or the
    seed date of a generated dataset while FREEZE_TODAY_TO_SEED is on."""
    return db_today(conn)


def _one(conn, sql, params=()):
    row = conn.execute(sql, params).fetchone()
    return row[0] if row and row[0] is not None else 0


def _pct(a, b):
    return round(100 * a / b, 1) if b else 0


# ---- KPIs ------------------------------------------------------------------------------
def _kpis(conn) -> dict:
    r = conn.execute(f"""
        SELECT COUNT(*) total,
               SUM({ACTIVE}) active,
               SUM({ACTIVE} AND priority = 'P1') p1,
               SUM({ACTIVE} AND priority = 'P2') p2,
               SUM({ACTIVE} AND is_kev = 1) kev,
               SUM({ACTIVE} AND due_date < ? AND exception_id IS NULL) overdue,
               SUM({ACTIVE} AND gaps > 0) gaps,
               SUM(status IN ('Fixed', 'Retest')) verify,
               SUM(risk_score) total_risk,
               SUM(CASE WHEN {ACTIVE} THEN risk_score ELSE 0 END) active_risk,
               AVG(CASE WHEN status = 'Closed' THEN julianday(fixed_at) - julianday(first_seen) END) mttr,
               AVG(CASE WHEN status = 'Closed' THEN julianday(closed_at) - julianday(fixed_at) END) mttv,
               SUM(status = 'Closed' AND date(fixed_at) <= due_date) on_time,
               SUM(status = 'Closed') closed,
               SUM(status = 'Closed' AND closed_at >= date(vs_today(), '-30 days')) closed_30d,
               SUM(first_seen >= date(vs_today(), '-30 days')) new_30d
          FROM findings""", (_today(conn),)).fetchone()
    d = {k: (r[k] or 0) for k in r.keys()}
    d["assets"] = _one(conn, "SELECT COUNT(*) FROM assets")
    d["assets_at_risk"] = _one(conn, "SELECT COUNT(*) FROM assets WHERE open_findings > 0")
    d["mttr"] = round(d["mttr"], 1)
    d["mttv"] = round(d["mttv"], 1)
    d["sla_compliance"] = _pct(d["on_time"], d["closed"])
    d["risk_reduction"] = _pct(d["total_risk"] - d["active_risk"], d["total_risk"])
    d["active_risk"] = round(d["active_risk"])
    return d


def kpis(conn) -> dict:
    return cached("kpis", _kpis, conn)


# ---- Distributions ------------------------------------------------------------------------
def _distributions(conn) -> dict:
    prio = dict(conn.execute(f"SELECT priority, COUNT(*) FROM findings WHERE {ACTIVE} GROUP BY priority").fetchall())
    sev = dict(conn.execute(f"SELECT {SEVERITY_SQL} s, COUNT(*) FROM findings WHERE {ACTIVE} GROUP BY s").fetchall())
    st = dict(conn.execute("SELECT status, COUNT(*) FROM findings GROUP BY status").fetchall())

    def by_asset(col, order="risk DESC", limit=None):
        rows = conn.execute(f"""SELECT a.{col} AS label, COUNT(*) AS findings, ROUND(SUM(f.risk_score)) AS risk,
                                       ROUND(AVG(f.risk_score), 1) AS avg_risk, SUM(f.priority = 'P1') AS p1
                                  FROM findings f JOIN assets a ON a.id = f.asset_id
                                 WHERE f.{ACTIVE} GROUP BY a.{col} ORDER BY {order}
                                 {f'LIMIT {int(limit)}' if limit else ''}""").fetchall()
        return [dict(r) for r in rows]

    return {
        "priority": {p: prio.get(p, 0) for p in PRIORITIES},
        "severity": {s: sev.get(s, 0) for s in SEVERITIES},
        "status": {s: st.get(s, 0) for s in STATUSES},
        "exposure": by_asset("exposure"),
        "device_class": by_asset("device_class"),
        "function": by_asset("business_function", limit=12),
        "owner_role": by_asset("owner_role", order="avg_risk DESC"),
        "environment": by_asset("environment", order="avg_risk DESC"),
        "privilege": by_asset("privilege_level", order="avg_risk DESC"),
    }


def distributions(conn) -> dict:
    return cached("distributions", _distributions, conn)


TOP_ASSET_ORDER = {
    # default: the assets with the most critical work first, then the single worst finding
    "p1": "p1_findings DESC, max_risk DESC, risk_total DESC",
    # alternative: total open risk (favours assets with many low findings)
    "total": "risk_total DESC, p1_findings DESC",
}


def top_assets(conn, limit=10, order="p1") -> list:
    """Highest-risk assets. order='p1' ranks by P1 count, then highest single risk score;
    order='total' ranks by the sum of active risk."""
    sql = TOP_ASSET_ORDER.get(order, TOP_ASSET_ORDER["p1"])
    return conn.execute(f"""SELECT id, asset_tag, hostname, asset_type, device_class, owner_role, criticality, exposure,
                                   open_findings, p1_findings, risk_total, max_risk
                              FROM assets WHERE open_findings > 0 ORDER BY {sql}, id LIMIT ?""", (limit,)).fetchall()


def top_findings(conn, limit=10) -> list:
    return conn.execute(f"""
        SELECT f.id, f.risk_score, f.priority, f.status, f.is_kev, f.cvss_score, f.due_date, f.rules,
               v.vuln_ref, v.title, v.cve_id, a.hostname, a.asset_tag, a.owner_role, a.exposure
          FROM findings f INDEXED BY idx_f_risk_score
          JOIN assets a ON a.id = f.asset_id JOIN vulnerabilities v ON v.id = f.vuln_id
         WHERE f.{ACTIVE} ORDER BY f.risk_score DESC LIMIT ?""", (limit,)).fetchall()


# ---- Evaluation: CVSS vs contextual priority --------------------------------------------------
def _matrix(conn) -> dict:
    matrix = {s: {p: 0 for p in PRIORITIES} for s in SEVERITIES}
    for sev, pri, n in conn.execute(f"SELECT {SEVERITY_SQL} s, priority, COUNT(*) FROM findings "
                                    f"WHERE {ACTIVE} GROUP BY s, priority"):
        matrix[sev][pri] = n
    order = {p: i for i, p in enumerate(PRIORITIES)}
    up = down = same = 0
    for sev, row in matrix.items():
        for pri, n in row.items():
            band = SEVERITY_TO_BAND[sev]
            if order[pri] < order[band]:
                up += n
            elif order[pri] > order[band]:
                down += n
            else:
                same += n
    total = up + down + same
    return {"matrix": matrix, "max": max([n for r in matrix.values() for n in r.values()] or [1]),
            "summary": {"escalated": up, "deescalated": down, "unchanged": same, "total": total,
                        "changed_pct": _pct(up + down, total)}}


def severity_priority(conn) -> dict:
    return cached("matrix", _matrix, conn)


def _ranking(conn, limit=15) -> dict:
    base = f"""SELECT f.id, v.vuln_ref, v.title, f.cvss_score, f.risk_score, f.priority, f.is_kev,
                      a.hostname, a.exposure, a.criticality, a.owner_role, a.environment
                 FROM findings f JOIN assets a ON a.id = f.asset_id JOIN vulnerabilities v ON v.id = f.vuln_id
                WHERE f.{ACTIVE}"""
    by_cvss = [dict(r) for r in conn.execute(base + " ORDER BY f.cvss_score DESC, f.id LIMIT ?", (limit,))]
    by_risk = [dict(r) for r in conn.execute(base + " ORDER BY f.risk_score DESC, f.id LIMIT ?", (limit,))]

    def stats(rows):
        return {"kev": sum(r["is_kev"] for r in rows),
                "exposed": sum(r["exposure"] in ref.EXPOSED for r in rows),
                "production": sum(r["environment"] == "Production" for r in rows),
                "nonprod": sum(r["environment"] in ("Development", "Testing / QA", "Lab / Sandbox") for r in rows)}
    # Precision of each method at catching what really matters: active KEV findings
    kev_total = _one(conn, f"SELECT COUNT(*) FROM findings WHERE {ACTIVE} AND is_kev = 1")
    n = max(kev_total, 1)
    kev_in_cvss = _one(conn, f"""SELECT SUM(is_kev) FROM (SELECT is_kev FROM findings WHERE {ACTIVE}
                                 ORDER BY cvss_score DESC, id LIMIT ?)""", (n,))
    kev_in_risk = _one(conn, f"""SELECT SUM(is_kev) FROM (SELECT is_kev FROM findings WHERE {ACTIVE}
                                 ORDER BY risk_score DESC, id LIMIT ?)""", (n,))
    return {"by_cvss": by_cvss, "by_risk": by_risk, "limit": limit,
            "overlap": len({r["id"] for r in by_cvss} & {r["id"] for r in by_risk}),
            "cvss_stats": stats(by_cvss), "risk_stats": stats(by_risk),
            "kev_total": kev_total, "kev_recall_cvss": _pct(kev_in_cvss, kev_total),
            "kev_recall_risk": _pct(kev_in_risk, kev_total)}


def overlap_text(overlap: int, limit: int) -> str:
    """Plain-English sentence for how many findings two top-N lists share."""
    if overlap <= 0:
        return f"None of the {limit} findings appear in both lists."
    if overlap >= limit:
        return f"All {limit} findings appear in both lists."
    if overlap == 1:
        return f"Only 1 of the {limit} findings appears in both lists."
    return f"{overlap} of the {limit} findings appear in both lists."


def ranking_comparison(conn) -> dict:
    return cached("ranking", _ranking, conn)


# ---- Trend (weekly, reconstructed from first_seen / closed_at) ------------------------------
def _trend(conn, weeks=52) -> dict:
    """Weekly series over the last year, starting no earlier than the first scan."""
    # the week series ends on the reference date, or at the latest scan if one came after it
    # (lab scans imported later keep their real time)
    end = datetime.fromisoformat(_today(conn)).replace(hour=23, minute=59, second=59)
    last_scan = conn.execute("SELECT MAX(datetime(imported_at)) FROM scans").fetchone()[0]
    if last_scan and datetime.fromisoformat(last_scan) > end:
        end = datetime.fromisoformat(last_scan[:10]).replace(hour=23, minute=59, second=59)
    first_scan = conn.execute("SELECT MIN(datetime(imported_at)) FROM scans").fetchone()[0]
    if first_scan:
        since = (end - datetime.fromisoformat(first_scan)).days // 7 + 1
        weeks = max(2, min(weeks, since))
    points = [end - timedelta(weeks=i) for i in range(weeks - 1, -1, -1)]
    first = points[0].strftime("%Y-%m-%d %H:%M:%S")
    # state before the window, then weekly deltas
    open0 = conn.execute("""SELECT COUNT(*), COALESCE(SUM(risk_score), 0), SUM(priority = 'P1') FROM findings
                             WHERE first_seen <= ? AND (closed_at IS NULL OR closed_at > ?)""", (first, first)).fetchone()
    opened = {r[0]: r[1:] for r in conn.execute(
        """SELECT CAST((julianday(first_seen) - julianday(?)) / 7 AS INTEGER) + 1 w, COUNT(*), SUM(risk_score),
                  SUM(priority = 'P1') FROM findings WHERE first_seen > ? GROUP BY w""", (first, first))}
    closed = {r[0]: r[1:] for r in conn.execute(
        """SELECT CAST((julianday(closed_at) - julianday(?)) / 7 AS INTEGER) + 1 w, COUNT(*), SUM(risk_score),
                  SUM(priority = 'P1') FROM findings WHERE closed_at > ? GROUP BY w""", (first, first))}
    n, risk, p1 = open0[0], open0[1], open0[2] or 0
    out = {"labels": [], "open": [], "risk": [], "p1": [], "new": [], "closed": []}
    for i, pt in enumerate(points):
        o, c = opened.get(i, (0, 0, 0)), closed.get(i, (0, 0, 0))
        if i:
            n += o[0] - c[0]
            risk += (o[1] or 0) - (c[1] or 0)
            p1 += (o[2] or 0) - (c[2] or 0)
        out["labels"].append(pt.strftime("%d %b"))
        out["open"].append(n)
        out["risk"].append(round(risk))
        out["p1"].append(p1)
        out["new"].append(o[0] if i else 0)
        out["closed"].append(c[0] if i else 0)
    return out


def trend(conn) -> dict:
    return cached("trend", _trend, conn)


# ---- Before vs after (baseline cohort) ------------------------------------------------------
def _before_after(conn) -> dict:
    baseline = conn.execute("SELECT * FROM scans WHERE scan_type = 'baseline' ORDER BY datetime(imported_at), id LIMIT 1").fetchone() \
        or conn.execute("SELECT * FROM scans ORDER BY datetime(imported_at), id LIMIT 1").fetchone()
    if baseline is None:
        return {}
    r = conn.execute(f"""
        SELECT COUNT(*) n, SUM(risk_score) risk, SUM(priority = 'P1') p1, SUM(is_kev) kev,
               SUM({ACTIVE}) n_after, SUM(CASE WHEN {ACTIVE} THEN risk_score ELSE 0 END) risk_after,
               SUM({ACTIVE} AND priority = 'P1') p1_after, SUM({ACTIVE} AND is_kev = 1) kev_after,
               SUM(priority IN ('P1', 'P2')) high, SUM({ACTIVE} AND priority IN ('P1', 'P2')) high_after
          FROM findings WHERE scan_id = ?""", (baseline["id"],)).fetchone()
    before = {"findings": r["n"] or 0, "risk": round(r["risk"] or 0), "p1": r["p1"] or 0, "kev": r["kev"] or 0,
              "high": r["high"] or 0}
    after = {"findings": r["n_after"] or 0, "risk": round(r["risk_after"] or 0), "p1": r["p1_after"] or 0,
             "kev": r["kev_after"] or 0, "high": r["high_after"] or 0}
    per_function = [dict(x) for x in conn.execute(f"""
        SELECT a.business_function AS label, ROUND(SUM(f.risk_score)) AS before_risk,
               ROUND(SUM(CASE WHEN f.{ACTIVE} THEN f.risk_score ELSE 0 END)) AS after_risk
          FROM findings f JOIN assets a ON a.id = f.asset_id WHERE f.scan_id = ?
         GROUP BY a.business_function ORDER BY before_risk DESC LIMIT 10""", (baseline["id"],))]
    return {"baseline": dict(baseline), "before": before, "after": after, "per_function": per_function,
            "change": {k: _pct(before[k] - after[k], before[k]) for k in before}}


def before_after(conn) -> dict:
    return cached("before_after", _before_after, conn)


def _reassessment_stats(conn) -> dict:
    rows = conn.execute("SELECT method, result, COUNT(*) n, SUM(score_before) b FROM reassessments "
                        "GROUP BY method, result").fetchall()
    fixed = sum(r["n"] for r in rows if r["result"] == "Verified Fixed")
    failed = sum(r["n"] for r in rows if r["result"] == "Still Vulnerable")
    by_method = {}
    for r in rows:
        by_method.setdefault(r["method"], {"Verified Fixed": 0, "Still Vulnerable": 0})[r["result"]] = r["n"]
    monthly = [dict(r) for r in conn.execute(
        """SELECT strftime('%Y-%m', performed_at) AS month, SUM(result = 'Verified Fixed') AS fixed,
                  SUM(result = 'Still Vulnerable') AS failed FROM reassessments
            GROUP BY month ORDER BY month DESC LIMIT 12""")][::-1]
    return {"verified": fixed, "failed": failed, "total": fixed + failed,
            "success_rate": _pct(fixed, fixed + failed), "by_method": by_method, "monthly": monthly,
            "risk_removed": round(sum(r["b"] or 0 for r in rows if r["result"] == "Verified Fixed"))}


def reassessment_stats(conn) -> dict:
    return cached("reassessment", _reassessment_stats, conn)


# ---- Threat-intelligence coverage & evidence gaps ---------------------------------------------
def _intel(conn) -> dict:
    v = conn.execute("""SELECT COUNT(*) total, SUM(source = 'NVD') cves, SUM(source = 'Non-CVE') non_cve,
                               SUM(source = 'Scanner') scanner, SUM(intel_status = 'Enriched') enriched,
                               SUM(intel_status = 'Pending') pending, SUM(intel_status = 'Not found') not_found,
                               SUM(epss IS NOT NULL) epss, SUM(in_kev) kev, SUM(exploit_maturity = 'Unknown') unknown
                          FROM vulnerabilities""").fetchone()
    f = conn.execute(f"""SELECT SUM(v.cve_id IS NOT NULL) on_cve, SUM(v.cve_id IS NULL) on_synth, COUNT(*) active
                           FROM findings f JOIN vulnerabilities v ON v.id = f.vuln_id WHERE f.{ACTIVE}""").fetchone()
    gaps = [
        ("Exploit maturity unknown", _one(conn, "SELECT SUM(open_findings) FROM vulnerabilities WHERE exploit_maturity = 'Unknown' AND in_kev = 0 AND epss IS NULL")),
        ("CVE without EPSS score", _one(conn, "SELECT SUM(open_findings) FROM vulnerabilities WHERE cve_id IS NOT NULL AND epss IS NULL AND in_kev = 0")),
        ("CVE not enriched from NVD", _one(conn, "SELECT SUM(open_findings) FROM vulnerabilities WHERE intel_status IN ('Pending', 'Not found')")),
        ("EDR claimed, not verified", _one(conn, "SELECT SUM(open_findings) FROM assets WHERE ctl_edr = 'Claimed' AND device_class IN ('Endpoint', 'Mobile', 'Server', 'Cloud')")),
        ("WAF claimed, not verified", _one(conn, "SELECT SUM(open_findings) FROM assets WHERE ctl_waf = 'Claimed' AND exposure IN ('Internet-facing', 'DMZ')")),
        ("Segmentation claimed, not verified", _one(conn, "SELECT SUM(open_findings) FROM assets WHERE ctl_segmentation = 'Claimed' AND exposure IN ('Internal', 'Isolated')")),
    ]
    epss_tiers = [dict(r) for r in conn.execute(
        """SELECT CASE WHEN in_kev = 1 THEN 'In CISA KEV' WHEN epss >= .5 THEN 'EPSS >= 50%'
                       WHEN epss >= .1 THEN 'EPSS 10-50%' WHEN epss >= .01 THEN 'EPSS 1-10%' ELSE 'EPSS < 1%' END AS tier,
                  COUNT(*) AS cves, SUM(open_findings) AS findings
             FROM vulnerabilities WHERE cve_id IS NOT NULL GROUP BY tier""")]
    tier_order = ["In CISA KEV", "EPSS >= 50%", "EPSS 10-50%", "EPSS 1-10%", "EPSS < 1%"]
    epss_tiers.sort(key=lambda r: tier_order.index(r["tier"]))
    return {"vulns": dict(v), "findings": dict(f), "gaps": gaps, "epss_tiers": epss_tiers,
            "active_with_gaps": _one(conn, f"SELECT COUNT(*) FROM findings WHERE {ACTIVE} AND gaps > 0")}


def intel_coverage(conn) -> dict:
    return cached("intel", _intel, conn)


# warmed in the background at start-up (database.warm_cache)
CACHED = (kpis, distributions, severity_priority, ranking_comparison, trend, before_after, reassessment_stats,
          intel_coverage)
