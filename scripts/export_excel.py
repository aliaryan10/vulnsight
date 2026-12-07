"""
scripts/export_excel.py - Export the dataset (with risk scores and remediation status) to one Excel workbook.

Usage:  python scripts/export_excel.py [output.xlsx]
Sheets: About, Assets (10,000), Vulnerabilities (5,000), Findings (500,000), Scans.
"""
import os
import sqlite3
import sys

import xlsxwriter

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB = os.path.join(BASE, "instance", "vulnsight.db")

SHEETS = {
    "Assets": """SELECT asset_tag, hostname, ip_address, asset_type, device_class, operating_system, site,
                        owner_name, owner_role, privilege_level, business_function, environment, criticality,
                        data_sensitivity, exposure, ctl_edr, ctl_waf, ctl_segmentation,
                        open_findings AS active_findings, p1_findings, ROUND(risk_total, 1) AS total_active_risk,
                        ROUND(max_risk, 1) AS highest_risk
                   FROM assets ORDER BY id""",
    "Vulnerabilities": """SELECT vuln_ref, source, cve_id, title, category, technology, vendor, product, fixed_version,
                                 cwe, cvss_score, cvss_vector, severity, default_port, service, published,
                                 epss, epss_percentile, in_kev, kev_date_added, kev_ransomware, exploit_maturity,
                                 open_findings AS active_findings, affected_assets
                            FROM vulnerabilities ORDER BY id""",
    "Findings": """SELECT printf('VLN-%06d', f.id) AS finding_id, a.asset_tag, a.hostname, a.owner_role,
                          a.business_function, a.environment, a.exposure, v.vuln_ref, v.title, v.source,
                          f.port, f.cvss_score, f.is_kev AS in_kev, f.risk_score, f.priority,
                          f.c_severity AS pts_severity, f.c_business AS pts_business, f.c_exposure AS pts_exposure,
                          f.c_exploit AS pts_exploit, f.c_access AS pts_access, f.c_controls AS pts_controls,
                          f.rules, f.gaps AS evidence_gaps, f.status, f.assigned_to, s.name AS first_scan,
                          substr(f.first_seen, 1, 10) AS first_seen, f.due_date, substr(f.fixed_at, 1, 10) AS fixed_at,
                          substr(f.closed_at, 1, 10) AS closed_at, f.reopen_count
                     FROM findings f JOIN assets a ON a.id = f.asset_id JOIN vulnerabilities v ON v.id = f.vuln_id
                     LEFT JOIN scans s ON s.id = f.scan_id ORDER BY f.id""",
    "Scans": """SELECT id, name, scan_type, source, substr(imported_at, 1, 10) AS scan_date, records_total,
                       records_new, records_updated, records_closed, records_reopened
                  FROM scans ORDER BY id""",
}
WIDTHS = {"title": 60, "hostname": 20, "owner_role": 26, "business_function": 22, "operating_system": 28,
          "cvss_vector": 44, "first_scan": 22, "name": 28, "owner_name": 20, "asset_type": 22}


def main(out):
    conn = sqlite3.connect(DB)
    wb = xlsxwriter.Workbook(out, {"constant_memory": True, "strings_to_urls": False})
    head = wb.add_format({"bold": True, "bg_color": "#1F4E79", "font_color": "#FFFFFF", "border": 1})
    bold = wb.add_format({"bold": True, "font_size": 14})

    about = wb.add_worksheet("About")
    about.set_column(0, 0, 110)
    counts = {k: conn.execute(f"SELECT COUNT(*) FROM ({q})").fetchone()[0] for k, q in SHEETS.items()}
    lines = [
        ("VulnSight synthetic research dataset", bold), ("", None),
        ("All assets, people, products and findings are fictional. Real CVEs use public NVD, FIRST EPSS and CISA KEV data.", None),
        ("", None),
        (f"Assets: {counts['Assets']:,}  -  devices with owner role, privilege, business function, environment, criticality, exposure, controls", None),
        (f"Vulnerabilities: {counts['Vulnerabilities']:,}  -  real CVEs (source NVD) and synthetic vulnerabilities (source Synthetic)", None),
        (f"Findings: {counts['Findings']:,}  -  one vulnerability on one asset/port, with contextual risk score (0-100), priority (P1-P4) and status", None),
        (f"Scans: {counts['Scans']:,}  -  baseline and scheduled scans, four weeks apart", None),
        ("", None),
        ("Risk score = pts_severity + pts_business + pts_exposure + pts_exploit + pts_access + pts_controls (negative), then guard-rails R1-R4.", None),
        ("Status: Open, In Progress, Fixed, Retest (active) and Closed (fix verified by retest or rescan).", None),
    ]
    for i, (text, fmt) in enumerate(lines):
        about.write(i, 0, text, fmt)

    for name, sql in SHEETS.items():
        ws = wb.add_worksheet(name)
        cur = conn.execute(sql)
        cols = [d[0] for d in cur.description]
        for j, c in enumerate(cols):
            ws.write(0, j, c, head)
            ws.set_column(j, j, WIDTHS.get(c, max(11, len(c) + 2)))
        ws.freeze_panes(1, 0)
        n = 0
        for n, row in enumerate(cur, start=1):
            ws.write_row(n, 0, row)
        ws.autofilter(0, 0, n, len(cols) - 1)
        print(f"{name}: {n:,} rows")
    wb.close()
    conn.close()
    print("Written", out)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.join(BASE, "VulnSight_Dataset.xlsx"))
