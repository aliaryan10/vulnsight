"""Final-round tests: offline assets, search fields, threat intelligence, data realism,
priority explanations, notifications and My work."""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import database                                       # noqa: E402
from tests.test_improvements import DATA, csrf, login, make_app  # noqa: E402,F401

ROOT = os.path.dirname(DATA)


class NoExternalRequestTests(unittest.TestCase):
    """The browser must never load anything from outside the network (internal bank network)."""
    # attributes / CSS that make the browser fetch something by itself
    LOADERS = re.compile(r"""(?:src|href|action|poster|data)\s*=\s*["']\s*(?:https?:)?//|url\(\s*["']?\s*(?:https?:)?//"""
                         r"""|@import\s+["']?\s*(?:https?:)?//|fetch\(\s*["']\s*(?:https?:)?//""", re.I)

    def files(self):
        for folder, exts in (("templates", (".html",)), ("static/css", (".css",)), ("static/js", (".js",)),
                             ("static/vendor", (".css",))):
            for dirpath, _, names in os.walk(os.path.join(ROOT, folder)):
                for n in names:
                    if n.endswith(exts):
                        yield os.path.join(dirpath, n)

    def test_no_external_loads_in_templates_css_js(self):
        offenders = []
        for path in self.files():
            with open(path, encoding="utf-8") as fh:
                for no, line in enumerate(fh, 1):
                    for m in self.LOADERS.finditer(line):
                        # plain hyperlinks the user clicks are allowed (<a href>), nothing that loads itself
                        if not re.search(r"<a\b[^>]*$", line[:m.start()]):
                            offenders.append(f"{os.path.relpath(path, ROOT)}:{no}: {line.strip()[:90]}")
        self.assertEqual(offenders, [])

    def test_fonts_are_self_hosted(self):
        css = open(os.path.join(ROOT, "static", "vendor", "fonts", "fonts.css"), encoding="utf-8").read()
        for family in ("Inter", "JetBrains Mono"):
            self.assertIn(f"font-family: '{family}'", css)
        for url in re.findall(r"url\(([^)]+)\)", css):
            self.assertTrue(os.path.exists(os.path.join(ROOT, "static", "vendor", "fonts", url)), url)

    def test_csp_allows_only_self(self):
        app, tmp = make_app()
        try:
            csp = login(app).get("/").headers["Content-Security-Policy"]
        finally:
            tmp.cleanup()
        self.assertNotIn("http", csp)
        self.assertIn("font-src 'self'", csp)


def seed_search(app):
    """Four assets, three vulnerabilities, six findings and two scans with known values."""
    conn = database.connect(app.config["DATABASE"])
    assets = [  # tag, host, ip, type, class, os, role, privilege, function, env, crit, sens, exposure, edr, max, total, open, p1
        ("AST-90001", "web-prod-01", "10.1.0.10", "Web Server", "Server", "Ubuntu 22.04", "System Administrator",
         "Administrator", "Payments & Cards", "Production", 4, "Restricted", "Internet-facing", "Verified", 92.5, 300, 3, 2),
        ("AST-90002", "hr-lt-02", "10.2.0.20", "Laptop", "Endpoint", "Windows 11", "HR Officer",
         "Standard", "Human Resources", "Corporate / End-User", 2, "Confidential", "Internal", "Claimed", 55.0, 80, 2, 0),
        ("AST-90003", "dev-vm-03", "10.3.0.30", "Virtual Machine", "Server", "Debian 12", "Software Developer",
         "Elevated", "Software Development", "Development", 1, "Internal", "Isolated", "None", 30.0, 30, 1, 0),
        ("AST-90004", "dmz-proxy-04", "172.16.0.4", "Load Balancer", "Network", "F5 TMOS", "Contractor / Third Party",
         "Elevated", "Digital Channels", "Staging / Pre-Production", 3, "Public", "DMZ", "None", 0, 0, 0, 0),
    ]
    for t in assets:
        conn.execute("""INSERT INTO assets (asset_tag, hostname, ip_address, asset_type, device_class, operating_system,
                        owner_role, privilege_level, business_function, environment, criticality, data_sensitivity,
                        exposure, ctl_edr, max_risk, risk_total, open_findings, p1_findings, last_scanned)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?, '2026-11-15 08:00:00')""", t)
    vulns = [  # ref, cve, title, vendor, product, cvss, sev, epss, published, kev, ransomware, maturity, cwe, open, assets
        ("CVE-2024-0001", "CVE-2024-0001", "Payment gateway remote code execution", "Acme", "PayGate", 9.8, "Critical",
         0.92, "2024-03-10", 1, "Known", "Active (KEV)", "CWE-94", 3, 2),
        ("CVE-2021-0002", "CVE-2021-0002", "Office macro spoofing", "Microsoft", "Office", 6.5, "Medium",
         0.04, "2021-06-01", 0, None, "Proof-of-Concept", "CWE-79", 2, 1),
        ("VSA-2025-00003", None, "Weak TLS configuration", "Generic", "TLS stack", 3.7, "Low",
         None, "2025-01-20", 0, None, "Unproven", "CWE-326", 1, 1),
    ]
    for t in vulns:
        conn.execute("""INSERT INTO vulnerabilities (vuln_ref, cve_id, title, vendor, product, cvss_score, severity, epss,
                        published, in_kev, kev_ransomware, exploit_maturity, cwe, open_findings, affected_assets, source)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?, CASE WHEN ? IS NULL THEN 'Non-CVE' ELSE 'NVD' END)""",
                     t + (t[1],))
    a = {r[0]: r[1] for r in conn.execute("SELECT asset_tag, id FROM assets")}
    v = {r[0]: r[1] for r in conn.execute("SELECT vuln_ref, id FROM vulnerabilities")}
    findings = [  # asset, vuln, port, status, cvss, kev, risk, prio, team, due, first_seen, exception, review, gaps
        ("AST-90001", "CVE-2024-0001", 443, "Open", 9.8, 1, 92.5, "P1", None, "2020-01-01", "2026-11-03 10:00:00", None, None, 0),
        ("AST-90001", "CVE-2021-0002", 0, "In Progress", 6.5, 0, 78.0, "P1", "Server Operations", "2027-03-01",
         "2026-10-20 10:00:00", None, None, 1),
        ("AST-90001", "VSA-2025-00003", 8443, "Fixed", 3.7, 0, 61.0, "P2", "Network Operations", "2026-12-20",
         "2026-09-01 10:00:00", None, None, 0),
        ("AST-90002", "CVE-2024-0001", 0, "Open", 9.8, 1, 55.0, "P3", None, "2021-05-05", "2026-12-01 10:00:00", 1, None, 0),
        ("AST-90002", "CVE-2021-0002", 0, "Open", 6.5, 0, 40.0, "P3", "Endpoint Engineering", "2028-01-01",
         "2026-12-05 10:00:00", None, "Not re-detected", 0),
        ("AST-90003", "VSA-2025-00003", 22, "Closed", 3.7, 0, 30.0, "P4", "Server Operations", "2026-06-01",
         "2025-12-01 10:00:00", None, None, 0),
    ]
    for (tag, ref_, port, st, cvss, kev, risk, prio, team, due, seen, exc, review, gaps) in findings:
        conn.execute("""INSERT INTO findings (asset_id, vuln_id, port, status, cvss_score, is_kev, risk_score, priority,
                        assigned_to, due_date, first_seen, exception_id, exception_until, review_flag, gaps,
                        closed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?, CASE WHEN ? = 'Closed' THEN '2026-07-01' END)""",
                     (a[tag], v[ref_], port, st, cvss, kev, risk, prio, team, due, seen, exc,
                      "2027-01-31" if exc else None, review, gaps, st))
    conn.execute("""INSERT INTO scans (name, scan_type, source, filename, imported_by, imported_at, records_total,
                    records_new, records_closed, records_review) VALUES
                    ('Lab baseline', 'baseline', 'OpenVAS', 'openvas_baseline.xml', 'analyst', '2026-12-09 07:30:00', 59, 59, 0, 0),
                    ('Lab rescan', 'rescan', 'OpenVAS', 'openvas_rescan.xml', 'admin', '2026-12-09 10:05:00', 53, 0, 4, 2)""")
    conn.commit()
    conn.close()


class SearchFieldTests(unittest.TestCase):
    """Every field on every page: natural words, numbers, comparisons, ranges and clear errors."""

    @classmethod
    def setUpClass(cls):
        cls.app, cls.tmp = make_app()
        seed_search(cls.app)
        cls.c = login(cls.app)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_scope(self, scope, q):
        from core import search
        from routes.assets import asset_filters
        from routes.findings import build_filters
        from routes.imports import scan_filters
        from routes.vulnerabilities import vuln_filters
        build, table, key = {"findings": (build_filters, "findings f", "f.id"),
                             "assets": (asset_filters, "assets", "hostname"),
                             "vulnerabilities": (vuln_filters, "vulnerabilities", "vuln_ref"),
                             "scans": (scan_filters, "scans", "name")}[scope]
        with self.app.test_request_context():
            where, params = build({"q": q})
            if isinstance(where, list):
                where = ("WHERE " + " AND ".join(where)) if where else ""
            conn = database.connect(self.app.config["DATABASE"])
            if scope == "findings":
                sql = f"SELECT a.hostname || '/' || v.vuln_ref FROM {table} JOIN assets a ON a.id = f.asset_id " \
                      f"JOIN vulnerabilities v ON v.id = f.vuln_id {where}"
            else:
                sql = f"SELECT {key} FROM {table} {where}"
            rows = {r[0] for r in conn.execute(sql, params)}
            conn.close()
        query = search.parse(q, search.SCOPES[scope])
        search.conditions(query, scope)
        return rows, query

    def check(self, scope, q, expected):
        rows, query = self.run_scope(scope, q)
        self.assertEqual(query.errors, [], f"{scope} {q}")
        self.assertEqual(rows, set(expected), f"{scope} {q}")

    def test_every_help_example_is_valid_on_its_page(self):
        from core import search
        pages = {"findings": "/findings/", "assets": "/assets/", "vulnerabilities": "/vulnerabilities/",
                 "scans": "/import/"}
        for scope, fields in search.SCOPES.items():
            html = self.c.get(pages[scope]).text
            for name, f in fields.items():
                term = f"{name}:{f.example}"
                self.assertIn(f'data-insert="{term}"'.replace(">", "&gt;").replace("<", "&lt;"), html,
                              f"{scope} help menu lacks {term}")
                rows, query = self.run_scope(scope, term)
                self.assertEqual(query.errors, [], f"{scope} {term}")
                self.assertEqual(query.applied, [(name, f.example)], f"{scope} {term}")
                r = self.c.get(pages[scope], query_string={"q": term})
                self.assertEqual(r.status_code, 200, f"{scope} {term}")
                self.assertNotIn("Ignored", r.text, f"{scope} {term}")

    def test_every_typed_field_explains_a_bad_value(self):
        from core import search
        for scope, fields in search.SCOPES.items():
            for name in fields:
                if name in ("asset", "host", "owner", "function", "type", "os", "site", "title", "vendor",
                            "product", "category", "team", "name", "source", "by", "ref", "cve") \
                        and not (scope == "scans" and name == "type") \
                        and not (scope == "vulnerabilities" and name == "source"):
                    continue                                     # free-text fields accept anything
                rows, query = self.run_scope(scope, f"{name}:@@bad@@")
                self.assertTrue(query.errors, f"{scope} {name}")
                self.assertIn(f"Ignored {name}:@@bad@@ — {name} accepts", query.errors[0], f"{scope} {name}")
                self.assertEqual(query.applied, [])

    def test_asset_fields(self):
        S = "assets"
        self.check(S, "environment:prod", {"web-prod-01"})
        self.check(S, "env:Development", {"dev-vm-03"})
        self.check(S, "env:staging", {"dmz-proxy-04"})
        self.check(S, "privilege:admin", {"web-prod-01"})
        self.check(S, "privilege:ELEVATED", {"dev-vm-03", "dmz-proxy-04"})
        self.check(S, "sensitivity:restricted", {"web-prod-01"})
        self.check(S, "sensitivity:conf", {"hr-lt-02"})
        self.check(S, "owner_role:hr", {"hr-lt-02"})
        self.check(S, "owner_role:contractor", {"dmz-proxy-04"})
        self.check(S, "role:admin", {"web-prod-01"})
        for q in ("criticality:critical", "criticality:4", "criticality:Crit"):
            self.check(S, q, {"web-prod-01"})
        self.check(S, "criticality:low", {"dev-vm-03"})
        self.check(S, "criticality:high..critical", {"web-prod-01", "dmz-proxy-04"})
        self.check(S, "criticality:3-4", {"web-prod-01", "dmz-proxy-04"})
        self.check(S, "criticality:>=medium", {"web-prod-01", "hr-lt-02", "dmz-proxy-04"})
        self.check(S, "criticality:<3", {"hr-lt-02", "dev-vm-03"})
        self.check(S, "exposure:internet", {"web-prod-01"})
        self.check(S, "exposure:exposed", {"web-prod-01", "dmz-proxy-04"})
        self.check(S, "exposure:dmz", {"dmz-proxy-04"})
        self.check(S, "edr:verified", {"web-prod-01"})
        self.check(S, "type:server", {"web-prod-01", "dev-vm-03"})
        self.check(S, "os:windows", {"hr-lt-02"})
        self.check(S, "ip:10.", {"web-prod-01", "hr-lt-02", "dev-vm-03"})
        self.check(S, "function:payments", {"web-prod-01"})
        self.check(S, "risk:>80", {"web-prod-01"})
        self.check(S, "risk:50..60", {"hr-lt-02"})
        self.check(S, "findings:>=2", {"web-prod-01", "hr-lt-02"})
        self.check(S, "p1:>0", {"web-prod-01"})
        self.check(S, "total:>100", {"web-prod-01"})
        self.check(S, "last_scanned:2026-11", {"web-prod-01", "hr-lt-02", "dev-vm-03", "dmz-proxy-04"})
        self.check(S, "asset:AST-90002", {"hr-lt-02"})
        _, q = self.run_scope(S, "criticality:huge")
        self.assertEqual(q.errors, ["Ignored criticality:huge — criticality accepts low, medium, high, critical or 1–4."])

    def test_finding_fields(self):
        S = "findings"
        self.check(S, "environment:prod", {"web-prod-01/CVE-2024-0001", "web-prod-01/CVE-2021-0002",
                                            "web-prod-01/VSA-2025-00003"})
        self.check(S, "criticality:medium", {"hr-lt-02/CVE-2024-0001", "hr-lt-02/CVE-2021-0002"})
        self.check(S, "risk:>80", {"web-prod-01/CVE-2024-0001"})
        self.check(S, "risk:60..80", {"web-prod-01/CVE-2021-0002", "web-prod-01/VSA-2025-00003"})
        self.check(S, "risk:<=30", {"dev-vm-03/VSA-2025-00003"})
        self.check(S, "cvss:>=9", {"web-prod-01/CVE-2024-0001", "hr-lt-02/CVE-2024-0001"})
        self.check(S, "cvss:6.5", {"web-prod-01/CVE-2021-0002", "hr-lt-02/CVE-2021-0002"})
        self.check(S, "epss:>0.5", {"web-prod-01/CVE-2024-0001", "hr-lt-02/CVE-2024-0001"})
        self.check(S, "epss:>50%", {"web-prod-01/CVE-2024-0001", "hr-lt-02/CVE-2024-0001"})
        self.check(S, "due:<2026-12-31", {"web-prod-01/CVE-2024-0001", "web-prod-01/VSA-2025-00003",
                                          "hr-lt-02/CVE-2024-0001", "dev-vm-03/VSA-2025-00003"})
        self.check(S, "due:2026-12", {"web-prod-01/VSA-2025-00003"})
        self.check(S, "first_seen:2026-12", {"hr-lt-02/CVE-2024-0001", "hr-lt-02/CVE-2021-0002"})
        self.check(S, "first_seen:2026-10-01..2026-11-30", {"web-prod-01/CVE-2024-0001", "web-prod-01/CVE-2021-0002"})
        self.check(S, "team:server", {"web-prod-01/CVE-2021-0002", "dev-vm-03/VSA-2025-00003"})
        self.check(S, "assigned:no", {"web-prod-01/CVE-2024-0001", "hr-lt-02/CVE-2024-0001"})
        self.check(S, "overdue:yes", {"web-prod-01/CVE-2024-0001"})       # the other past-due one is accepted
        self.check(S, "accepted:yes", {"hr-lt-02/CVE-2024-0001"})
        self.check(S, "review:yes", {"hr-lt-02/CVE-2021-0002"})
        self.check(S, "gaps:yes", {"web-prod-01/CVE-2021-0002"})
        self.check(S, "priority:p1", {"web-prod-01/CVE-2024-0001", "web-prod-01/CVE-2021-0002"})
        self.check(S, "priority:critical,high", {"web-prod-01/CVE-2024-0001", "web-prod-01/CVE-2021-0002",
                                                 "web-prod-01/VSA-2025-00003"})
        self.check(S, "status:open,fixed", {"web-prod-01/CVE-2024-0001", "web-prod-01/VSA-2025-00003",
                                            "hr-lt-02/CVE-2024-0001", "hr-lt-02/CVE-2021-0002"})
        self.check(S, "status:in-progress", {"web-prod-01/CVE-2021-0002"})
        self.check(S, "severity:low", {"web-prod-01/VSA-2025-00003", "dev-vm-03/VSA-2025-00003"})
        self.check(S, "kev:yes", {"web-prod-01/CVE-2024-0001", "hr-lt-02/CVE-2024-0001"})
        self.check(S, "port:8000..9000", {"web-prod-01/VSA-2025-00003"})
        self.check(S, "exposure:internet privilege:admin owner_role:sysadmin sensitivity:restricted priority:p1 "
                      "kev:yes", {"web-prod-01/CVE-2024-0001"})
        self.check(S, "vendor:microsoft published:2021", {"web-prod-01/CVE-2021-0002", "hr-lt-02/CVE-2021-0002"})
        self.check(S, "exploitation:kev cwe:94", {"web-prod-01/CVE-2024-0001", "hr-lt-02/CVE-2024-0001"})
        self.check(S, "closed:2026-07", {"dev-vm-03/VSA-2025-00003"})
        self.check(S, "id:1", {"web-prod-01/CVE-2024-0001"})
        self.check(S, "id:VLN-000001", {"web-prod-01/CVE-2024-0001"})

    def test_vulnerability_fields(self):
        S = "vulnerabilities"
        self.check(S, "vendor:micro", {"CVE-2021-0002"})
        self.check(S, "published:>=2024", {"CVE-2024-0001", "VSA-2025-00003"})
        self.check(S, "published:<2024-03-10", {"CVE-2021-0002"})
        self.check(S, "published:2024-03-10", {"CVE-2024-0001"})
        self.check(S, "cvss:>=9", {"CVE-2024-0001"})
        self.check(S, "cvss:3..7", {"CVE-2021-0002", "VSA-2025-00003"})
        self.check(S, "epss:<0.1", {"CVE-2021-0002"})
        self.check(S, "exploitation:poc", {"CVE-2021-0002"})
        self.check(S, "ransomware:known", {"CVE-2024-0001"})
        self.check(S, "source:non-cve", {"VSA-2025-00003"})
        self.check(S, "findings:>1", {"CVE-2024-0001", "CVE-2021-0002"})
        self.check(S, "assets:2", {"CVE-2024-0001"})
        self.check(S, "title:macro", {"CVE-2021-0002"})
        self.check(S, "severity:critical,low", {"CVE-2024-0001", "VSA-2025-00003"})

    def test_scan_fields(self):
        S = "scans"
        self.check(S, "type:rescan", {"Lab rescan"})
        self.check(S, "imported:2026-12-09", {"Lab baseline", "Lab rescan"})
        self.check(S, "fixed:>0", {"Lab rescan"})
        self.check(S, "review:2", {"Lab rescan"})
        self.check(S, "records:>55", {"Lab baseline"})
        self.check(S, "by:admin", {"Lab rescan"})
        html = self.c.get("/import/", query_string={"q": "type:rescan"}).text
        self.assertIn("Lab rescan", html)
        self.assertNotIn("Lab baseline", html)

    def test_messages_on_the_page(self):
        html = self.c.get("/findings/", query_string={"q": "criticality:huge risk:>80 criticalty:high"}).text
        self.assertIn("Ignored criticality:huge — criticality accepts low, medium, high, critical or 1–4.", html)
        self.assertIn("is not a search field. Did you mean criticality:?", html)
        self.assertIn("risk: &gt;80", html)                       # the valid term still applies
        html = self.c.get("/assets/", query_string={"q": "overdue:yes"}).text
        self.assertIn("Not a field on this page", html)

    def test_global_search(self):
        def groups(q):
            html = self.c.get("/search", query_string={"q": q}).text
            return html, {s for s in ("findings", "assets", "vulnerabilities", "scans") if f'id="{s}"' in html}
        html, g = groups("risk:>80")                              # findings and assets both have risk
        self.assertEqual(g, {"findings", "assets"})
        self.assertIn("web-prod-01", html)
        html, g = groups("overdue:yes")
        self.assertEqual(g, {"findings"})
        self.assertIn("Assets not searched", html)
        html, g = groups("vendor:microsoft")
        self.assertEqual(g, {"findings", "vulnerabilities"})
        html, g = groups("type:rescan")
        self.assertIn("scans", g)
        html, g = groups("criticality:huge env:prod")
        self.assertIn("criticality accepts low, medium, high, critical or 1–4", html)
        self.assertEqual(html.count("criticality accepts"), 1)     # reported once, not per section
        # the top bar's help menu lists every field of every page
        from core import search
        top = self.c.get("/").text
        for name in search.ALL_FIELDS:
            self.assertIn(f'data-insert="{name}:', top, name)
