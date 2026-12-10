"""
metrics_export.py - Evaluation metrics as CSV or XLSX (Reports page).

One table per evaluation question, the same numbers the Reports page shows:
  Summary        escalated / de-escalated vs CVSS, risk reduction, MTTR, SLA compliance,
                 fix success rate, KEV recall
  Before-after   baseline scan vs today (findings, risk, P1, KEV, high/critical)
  CVSS vs risk   the severity-band x priority matrix
  By function    open risk per business function before and after
  Reassessment   verification results per month
"""
from __future__ import annotations

import csv
import io

from . import analytics
from .database import today as db_today
from .timeutil import local_now, tz_label, to_local


def collect(conn) -> dict:
    k = analytics.kpis(conn)
    sp = analytics.severity_priority(conn)
    ba = analytics.before_after(conn)
    rs = analytics.reassessment_stats(conn)
    rk = analytics.ranking_comparison(conn)
    s = sp["summary"]
    summary = [
        ("Active findings", k["active"], "findings"),
        ("Escalated vs CVSS band", s["escalated"], "findings (higher priority than CVSS severity)"),
        ("De-escalated vs CVSS band", s["deescalated"], "findings (lower priority than CVSS severity)"),
        ("Unchanged vs CVSS band", s["unchanged"], "findings"),
        ("Re-prioritised", s["changed_pct"], "% of active findings"),
        ("Risk reduction", k["risk_reduction"], "% of all risk ever detected"),
        ("Open risk (sum of scores)", k["active_risk"], "points"),
        ("Mean time to remediate (MTTR)", k["mttr"], "days, first seen to fixed"),
        ("Mean time to verify", k["mttv"], "days, fixed to verified closed"),
        ("SLA compliance", k["sla_compliance"], "% of closed findings fixed by the due date"),
        ("SLA overdue", k["overdue"], "active findings past the due date"),
        ("Fix success rate", rs["success_rate"], "% of reassessments verified fixed"),
        ("Reassessments verified fixed", rs["verified"], "reassessments"),
        ("Reassessments still vulnerable", rs["failed"], "reassessments"),
        ("KEV recall, top-N by risk", rk["kev_recall_risk"], f"% of {rk['kev_total']} active KEV findings"),
        ("KEV recall, top-N by CVSS", rk["kev_recall_cvss"], f"% of {rk['kev_total']} active KEV findings"),
        ("Top-15 overlap, risk vs CVSS", rk["overlap"], f"of {rk['limit']} findings"),
    ]
    labels = {"findings": "Findings", "risk": "Open risk", "p1": "P1 findings", "kev": "KEV findings",
              "high": "High/critical findings"}
    before_after = [(labels[m], ba["before"][m], ba["after"][m], ba["change"][m]) for m in labels] \
        if ba.get("before") else []
    matrix = [(sev, *[sp["matrix"][sev][p] for p in ("P1", "P2", "P3", "P4")]) for sev in sp["matrix"]]
    functions = [(r["label"], r["before_risk"], r["after_risk"]) for r in ba.get("per_function", [])]
    monthly = [(r["month"], r["fixed"], r["failed"]) for r in rs["monthly"]]
    return {
        "generated": local_now().strftime("%Y-%m-%d %H:%M") + " " + tz_label(),
        "as_of": db_today(conn),          # the date overdue and SLA figures are measured against
        "baseline": (ba["baseline"]["name"] + " (" + to_local(ba["baseline"]["imported_at"]).strftime("%Y-%m-%d %H:%M") + ")")
        if ba.get("baseline") else "",
        "sheets": [
            ("Summary", ["Metric", "Value", "Unit / definition"], summary),
            ("Before-after", ["Measure", "Baseline scan", "Today", "Change %"], before_after),
            ("CVSS vs risk", ["CVSS severity", "P1", "P2", "P3", "P4"], matrix),
            ("By function", ["Business function", "Risk at baseline", "Risk today"], functions),
            ("Reassessment", ["Month", "Verified fixed", "Still vulnerable"], monthly),
        ],
    }


def to_csv(data: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["VulnSight evaluation metrics", data["generated"]])
    w.writerow(["Data as of", data["as_of"]])
    w.writerow(["Baseline", data["baseline"]])
    for name, header, rows in data["sheets"]:
        w.writerow([])
        w.writerow([name])
        w.writerow(header)
        w.writerows(rows)
    return buf.getvalue()


def to_xlsx(data: dict) -> bytes:
    import xlsxwriter
    out = io.BytesIO()
    wb = xlsxwriter.Workbook(out, {"in_memory": True})
    bold = wb.add_format({"bold": True, "bg_color": "#e8eef8", "border": 1})
    title = wb.add_format({"bold": True, "font_size": 13})
    note = wb.add_format({"font_color": "#6b7280"})
    for name, header, rows in data["sheets"]:
        ws = wb.add_worksheet(name)
        ws.write(0, 0, f"VulnSight - {name}", title)
        ws.write(1, 0, f"Generated {data['generated']} · data as of {data['as_of']} · baseline: {data['baseline']}", note)
        ws.write_row(3, 0, header, bold)
        for i, row in enumerate(rows, start=4):
            ws.write_row(i, 0, row)
        ws.set_column(0, 0, 34)
        ws.set_column(1, len(header) - 1, 18)
        if name == "Summary":
            ws.set_column(2, 2, 52)
        ws.freeze_panes(4, 0)
    wb.close()
    return out.getvalue()
